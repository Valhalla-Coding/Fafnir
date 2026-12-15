//! HTTP(S) downloads. Fafnir only ever requests data; it serves nothing.

use serde::Serialize;
use std::{
    path::{Path, PathBuf},
    sync::{Arc, Mutex, atomic::{AtomicBool, Ordering}},
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// Where a download's pieces go: `.part` in `incomplete`, the finished file wherever `settings` routes it.
#[derive(Clone, Debug)]
/// `alts`: more sources of the same file (G2 hits with the same SHA-1), tried in turn when one fails, as Shareaza does.
pub struct Target { pub incomplete: PathBuf, pub root: PathBuf, pub settings: crate::settings::Settings, pub sha1: Option<[u8; 20]>, pub alts: Vec<reqwest::Url> }

impl Target {
    fn final_dir(&self, name: &str) -> PathBuf { self.settings.final_path(&self.root, name) }
}

/// One shared download speed limit for HTTP and FTP (KiB/s, 0 = none), as a token bucket.
#[derive(Default)]
pub struct Limiter { kib: std::sync::atomic::AtomicU32, bucket: tokio::sync::Mutex<Option<(tokio::time::Instant, f64)>> }

impl Limiter {
    pub fn set(&self, kib: u32) { self.kib.store(kib, Ordering::Relaxed) }

    /// Waits until `n` more bytes fit under the limit.
    pub async fn take(&self, n: usize) {
        let kib = self.kib.load(Ordering::Relaxed);
        if kib == 0 { return; }
        let rate = kib as f64 * 1024.0;
        let mut b = self.bucket.lock().await;
        let now = tokio::time::Instant::now();
        let (last, tokens) = b.unwrap_or((now, rate));
        let tokens = (tokens + now.duration_since(last).as_secs_f64() * rate).min(rate) - n as f64;
        *b = Some((now, tokens));
        if tokens < 0.0 { tokio::time::sleep(std::time::Duration::from_secs_f64(-tokens / rate)).await; }
    }
}

/// How a download reaches the server. Callers pick this only after the connection guard has passed.
#[derive(Clone)]
pub enum Via { Http(reqwest::Client), Ftp }

#[derive(Clone, Debug, Serialize, PartialEq)]
#[serde(tag = "state", content = "error", rename_all = "lowercase")]
pub enum State { Running, Done, Failed(String), Cancelled, /** failed, tries again shortly */ Retrying(String) }

/// Pause between automatic tries; Gnutella hosts answer 503 while all their upload slots are busy.
/// A queued Gnutella download gives up after this long; the shortest re-ask gap we honour, in seconds.
const MAX_QUEUE: std::time::Duration = std::time::Duration::from_secs(2 * 3600);
const QUEUE_POLL_MIN: u64 = if cfg!(test) { 0 } else { 5 };
const RETRY_WAIT: std::time::Duration = std::time::Duration::from_millis(if cfg!(test) { 50 } else { 60_000 });

#[derive(Clone, Debug, Serialize)]
pub struct Download {
    pub id: u64,
    pub url: String,
    pub name: String,
    pub size: Option<u64>,
    pub done: u64,
    #[serde(flatten)]
    pub state: State,
    /// Failed tries so far.
    pub tries: u32,
    /// The finished file, relative to the download root.
    pub path: Option<String>,
    /// How many sources the download can try, and which one it is on (0-based).
    pub sources: usize,
    pub source: usize,
    /// The program serving the file, from the source's Server header.
    pub client: Option<String>,
    /// Unix seconds: when it was added, and when it ended.
    pub added: u64,
    pub ended_at: Option<u64>,
    #[serde(skip)]
    cancel: Arc<AtomicBool>,
    #[serde(skip)]
    target: Option<Target>,
    #[serde(skip)]
    ended: Option<std::time::Instant>,
}

impl Download {
    fn delete_file(&self) {
        let Some(t) = &self.target else { return };
        let f = match (&self.state, &self.path) {
            (State::Done, Some(rel)) => t.root.join(rel),
            (State::Done, None) => return,
            _ => t.incomplete.join(format!("{}.part", self.name)),
        };
        let _ = std::fs::remove_file(f);
    }
}

#[derive(Default)]
pub struct Downloads { list: Mutex<Vec<Download>>, next: Mutex<u64> }

impl Downloads {
    pub fn list(&self) -> Vec<Download> { self.list.lock().unwrap().clone() }

    pub fn cancel(&self, id: u64) -> bool {
        self.list.lock().unwrap().iter().find(|d| d.id == id).map(|d| d.cancel.store(true, Ordering::Relaxed)).is_some()
    }

    /// Takes a finished, failed or cancelled download off the list and deletes its file from the disk:
    /// the finished file, or the unfinished `.part`.
    pub fn remove(&self, id: u64) -> bool {
        let mut l = self.list.lock().unwrap();
        let Some(i) = l.iter().position(|d| d.id == id && !matches!(d.state, State::Running | State::Retrying(_))) else { return false };
        l.remove(i).delete_file();
        true
    }

    /// Forgets failed downloads that ended more than `hours` ago (0 = keep them).
    pub fn forget_failed(&self, hours: u32) {
        if hours == 0 { return; }
        let max = std::time::Duration::from_secs(hours as u64 * 3600);
        self.list.lock().unwrap().retain(|d| {
            let keep = !matches!(d.state, State::Failed(_)) || d.ended.is_none_or(|t| t.elapsed() < max);
            if !keep { d.delete_file(); }
            keep
        });
    }

    /// URL and target of a failed or cancelled download, so the caller can pass the connection guard again before `retry`.
    pub fn retry_info(&self, id: u64) -> Option<(reqwest::Url, Target)> {
        let l = self.list.lock().unwrap();
        let d = l.iter().find(|d| d.id == id && matches!(d.state, State::Failed(_) | State::Cancelled))?;
        Some((d.url.parse().ok()?, d.target.clone()?))
    }

    pub fn retry(self: &Arc<Self>, id: u64, via: Via, url: reqwest::Url, target: Target, limit: Arc<Limiter>) {
        let cancel = Arc::new(AtomicBool::new(false));
        self.update(id, |d| { d.state = State::Running; d.tries = 0; d.ended = None; d.ended_at = None; d.cancel = cancel.clone(); });
        let name = self.list.lock().unwrap().iter().find(|d| d.id == id).map(|d| d.name.clone()).unwrap_or_default();
        self.spawn(id, via, url, name, target, cancel, limit);
    }

    fn update(&self, id: u64, f: impl FnOnce(&mut Download)) {
        if let Some(d) = self.list.lock().unwrap().iter_mut().find(|d| d.id == id) { f(d) }
    }

    /// Starts a download into `dir` with a client the caller has already bound to the right proxy.
    // shortcut: every download starts at once with no queue limit; add a semaphore when the UI can add many at a time.
    /// `name`: file name to save as (G2 hits carry one); None = take it from the URL.
    pub fn start(self: &Arc<Self>, via: Via, url: reqwest::Url, name: Option<&str>, target: Target, limit: Arc<Limiter>) -> u64 {
        let id = { let mut n = self.next.lock().unwrap(); *n += 1; *n };
        let name = name.map(clean_name).unwrap_or_else(|| file_name(&url));
        let cancel = Arc::new(AtomicBool::new(false));
        self.list.lock().unwrap().push(Download { id, url: url.to_string(), name: name.clone(), size: None, done: 0, state: State::Running, tries: 0, path: None, sources: 1 + target.alts.len(), source: 0, client: None, added: g2::client::now(), ended_at: None, cancel: cancel.clone(), target: Some(target.clone()), ended: None });
        self.spawn(id, via, url, name, target, cancel, limit);
        id
    }

    /// Runs one download, trying again up to `settings.retries` times after a failure.
    #[allow(clippy::too_many_arguments)]
    fn spawn(self: &Arc<Self>, id: u64, via: Via, url: reqwest::Url, name: String, target: Target, cancel: Arc<AtomicBool>, limit: Arc<Limiter>) {
        let me = self.clone();
        tokio::spawn(async move {
            let mut tries = 0;
            let sources: Vec<reqwest::Url> = std::iter::once(url).chain(target.alts.iter().cloned()).collect();
            let mut src = 0;
            let state = loop {
                let url = &sources[src];
                let res = match &via {
                    Via::Http(client) => fetch(&me, id, client, url.clone(), &target, &name, &cancel, &limit).await,
                    Via::Ftp => fetch_ftp(&me, id, url, &target, &name, &cancel, &limit).await,
                };
                match res {
                    Ok(true) => break State::Done,
                    Ok(false) => break State::Cancelled,
                    // another source of the same file: try it at once, a try counts only when every source failed
                    Err(_) if src + 1 < sources.len() => { src += 1; let u = sources[src].to_string(); me.update(id, |d| { d.url = u; d.source = src; d.client = None; }); }
                    Err(e) => {
                        src = 0;
                        let u = sources[0].to_string();
                        me.update(id, |d| { d.url = u; d.source = 0; });
                        tries += 1;
                        me.update(id, |d| d.tries = tries);
                        // a bad hash can't get better by asking again
                        if tries > target.settings.retries || (e.contains("SHA-1") && sources.len() == 1) { break State::Failed(e); }
                        me.update(id, |d| d.state = State::Retrying(e));
                        let until = tokio::time::Instant::now() + RETRY_WAIT;
                        while tokio::time::Instant::now() < until && !cancel.load(Ordering::Relaxed) { tokio::time::sleep(std::time::Duration::from_millis(250)).await; }
                        if cancel.load(Ordering::Relaxed) { break State::Cancelled; }
                        me.update(id, |d| d.state = State::Running);
                    }
                }
            };
            me.update(id, |d| { d.state = state; d.ended = Some(std::time::Instant::now()); d.ended_at = Some(g2::client::now()); });
        });
    }
}

// Ok(false) = cancelled. Resumes from `<name>.part` when the server supports ranges.
#[allow(clippy::too_many_arguments)]
async fn fetch(dl: &Downloads, id: u64, client: &reqwest::Client, url: reqwest::Url, t: &Target, name: &str, cancel: &AtomicBool, limit: &Limiter) -> Result<bool, String> {
    let dir = &t.incomplete;
    tokio::fs::create_dir_all(dir).await.map_err(|e| format!("can't create the download folder: {e}"))?;
    let part = dir.join(format!("{name}.part"));
    let have = tokio::fs::metadata(&part).await.map(|m| m.len()).unwrap_or(0);
    // Gnutella sources (Shareaza and friends) queue a downloader that says X-Queue, and keep its place while it
    // asks again on the same connection between pollMin and pollMax (UploadTransferHTTP.cpp). reqwest's pool
    // keeps that connection, so asking again after pollMin holds the place.
    let gnutella = url.path().starts_with("/uri-res/") || url.path().starts_with("/get/");
    let queued_since = std::time::Instant::now();
    let mut resp = loop {
        let mut req = client.get(url.clone());
        if have > 0 { req = req.header(reqwest::header::RANGE, format!("bytes={have}-")); }
        if gnutella { req = req.header("X-Queue", "0.1").header("X-Features", "g2/1.0"); }
        let resp = req.send().await.map_err(|e| format!("request failed: {}", error_chain(&e)))?;
        let server = resp.headers().get(reqwest::header::SERVER).and_then(|v| v.to_str().ok()).map(|v| v.chars().take(60).collect::<String>());
        if server.is_some() { dl.update(id, |d| d.client = server); }
        let queue = resp.headers().get("x-queue").and_then(|v| v.to_str().ok()).map(str::to_string);
        let (true, Some(q)) = (resp.status() == reqwest::StatusCode::SERVICE_UNAVAILABLE && gnutella, queue) else { break resp };
        let _ = resp.bytes().await; // empty body; reading it hands the connection back to the pool
        if queued_since.elapsed() > MAX_QUEUE { return Err("waited 2 hours in the source's queue".into()); }
        let field = |k: &str| q.split(',').find_map(|f| f.trim().strip_prefix(k)?.strip_prefix('=')?.trim().parse::<u64>().ok());
        let wait = std::time::Duration::from_secs(field("pollMin").unwrap_or(45).clamp(QUEUE_POLL_MIN, 300));
        let place = match (field("position"), field("length")) { (Some(p), Some(l)) => format!("queued at the source, place {p} of {l}"), _ => "queued at the source".into() };
        dl.update(id, |d| d.state = State::Retrying(place));
        let until = tokio::time::Instant::now() + wait;
        while tokio::time::Instant::now() < until { if cancel.load(Ordering::Relaxed) { return Ok(false); } tokio::time::sleep(std::time::Duration::from_millis(250)).await; }
        dl.update(id, |d| d.state = State::Running);
    };
    let status = resp.status();
    if !status.is_success() { return Err(format!("server answered {status}")); }
    let resumed = status == reqwest::StatusCode::PARTIAL_CONTENT;
    let mut done = if resumed { have } else { 0 };
    let size = resp.content_length().map(|l| l + done);
    dl.update(id, |d| { d.size = size; d.done = done; });
    let mut file = tokio::fs::OpenOptions::new().create(true).write(true).append(resumed).truncate(!resumed).open(&part).await
        .map_err(|e| format!("can't write {}: {e}", part.display()))?;
    while let Some(chunk) = resp.chunk().await.map_err(|e| format!("connection lost: {e}"))? {
        if cancel.load(Ordering::Relaxed) { return Ok(false); } // .part stays, so a retry resumes
        limit.take(chunk.len()).await;
        file.write_all(&chunk).await.map_err(|e| format!("write failed: {e}"))?;
        done += chunk.len() as u64;
        dl.update(id, |d| d.done = done);
    }
    finish(dl, id, file, &part, t, name, size, done).await
}

#[allow(clippy::too_many_arguments)]
async fn finish(dl: &Downloads, id: u64, mut file: tokio::fs::File, part: &Path, t: &Target, name: &str, size: Option<u64>, done: u64) -> Result<bool, String> {
    file.flush().await.map_err(|e| format!("write failed: {e}"))?;
    drop(file);
    if size.is_some_and(|s| s != done) { return Err(format!("connection ended early at {done} bytes")); }
    if let Some(want) = t.sha1 {
        let got = sha1_of(part).await.map_err(|e| format!("can't check the file: {e}"))?;
        if got != want {
            let _ = tokio::fs::remove_file(part).await; // wrong or poisoned data: never keep it, never resume from it
            return Err("the file doesn't match its SHA-1, so it was discarded".into());
        }
    }
    let dir = &t.final_dir(name);
    tokio::fs::create_dir_all(dir).await.map_err(|e| format!("can't create {}: {e}", dir.display()))?;
    let dest = unique(dir, name);
    // rename fails across disks (in-progress folder elsewhere); fall back to copy + delete
    if tokio::fs::rename(part, &dest).await.is_err() {
        tokio::fs::copy(part, &dest).await.map_err(|e| format!("can't finish the file: {e}"))?;
        tokio::fs::remove_file(part).await.map_err(|e| format!("can't remove {}: {e}", part.display()))?;
    }
    let rel = dest.strip_prefix(&t.root).ok().map(|p| p.to_string_lossy().replace('\\', "/"));
    dl.update(id, |d| { d.name = dest.file_name().unwrap_or_default().to_string_lossy().into_owned(); d.path = rel; });
    Ok(true)
}

/// FTP, passive mode, binary. Log in from the link (ftp://user:pass@host/path) or anonymously; resumes with REST.
async fn fetch_ftp(dl: &Downloads, id: u64, url: &reqwest::Url, t: &Target, name: &str, cancel: &AtomicBool, limit: &Limiter) -> Result<bool, String> {
    use suppaftp::{tokio::AsyncFtpStream, types::FileType};
    let dir = &t.incomplete;
    tokio::fs::create_dir_all(dir).await.map_err(|e| format!("can't create the download folder: {e}"))?;
    let host = url.host_str().ok_or("link has no host")?;
    let mut ftp = AsyncFtpStream::connect((host, url.port().unwrap_or(21))).await.map_err(|e| format!("can't connect: {e}"))?;
    let user = if url.username().is_empty() { "anonymous".to_string() } else { percent_decode(url.username()) };
    let pass = url.password().map(percent_decode).unwrap_or_else(|| "anonymous@".into());
    ftp.login(user.as_str(), pass.as_str()).await.map_err(|e| format!("login failed: {e}"))?;
    ftp.transfer_type(FileType::Binary).await.map_err(|e| e.to_string())?;
    let path = percent_decode(url.path());
    let total = ftp.size(&path).await.ok().map(|s| s as u64);
    let part = dir.join(format!("{name}.part"));
    let have = tokio::fs::metadata(&part).await.map(|m| m.len()).unwrap_or(0);
    let resumed = have > 0 && total.is_none_or(|t| have < t) && ftp.resume_transfer(have as usize).await.is_ok();
    let mut done = if resumed { have } else { 0 };
    dl.update(id, |d| { d.size = total; d.done = done; });
    let mut file = tokio::fs::OpenOptions::new().create(true).write(true).append(resumed).truncate(!resumed).open(&part).await
        .map_err(|e| format!("can't write {}: {e}", part.display()))?;
    let mut stream = ftp.retr_as_stream(&path).await.map_err(|e| format!("server refused the file: {e}"))?;
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        if cancel.load(Ordering::Relaxed) { return Ok(false); }
        let n = stream.read(&mut buf).await.map_err(|e| format!("connection lost: {e}"))?;
        if n == 0 { break; }
        limit.take(n).await;
        file.write_all(&buf[..n]).await.map_err(|e| format!("write failed: {e}"))?;
        done += n as u64;
        dl.update(id, |d| d.done = done);
    }
    stream.finish().await.map_err(|e| format!("transfer did not complete: {e}"))?;
    let _ = ftp.quit().await;
    finish(dl, id, file, &part, t, name, total, done).await
}

async fn sha1_of(path: &Path) -> std::io::Result<[u8; 20]> {
    let mut f = tokio::fs::File::open(path).await?;
    let (mut h, mut buf) = (sha1_smol::Sha1::new(), vec![0u8; 256 * 1024]);
    loop {
        let n = f.read(&mut buf).await?;
        if n == 0 { return Ok(h.digest().bytes()); }
        h.update(&buf[..n]);
    }
}

/// Last URL path segment, decoded and made safe as a file name.
pub fn file_name(url: &reqwest::Url) -> String {
    let raw = url.path_segments().and_then(|mut s| s.next_back()).unwrap_or("");
    clean_name(&percent_decode(raw))
}

/// Makes any name from the network safe as a single file name.
pub fn clean_name(decoded: &str) -> String {
    let clean: String = decoded.chars().map(|c| if c.is_control() || r#"/\:*?"<>|"#.contains(c) { '_' } else { c }).collect();
    let clean = clean.trim().trim_start_matches('.').to_string();
    if clean.is_empty() { "download".into() } else { clean.chars().take(200).collect() }
}

fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let (mut out, mut i) = (Vec::with_capacity(b.len()), 0);
    while i < b.len() {
        let hex = |j: usize| b.get(j).and_then(|c| (*c as char).to_digit(16));
        match (b[i], hex(i + 1), hex(i + 2)) {
            (b'%', Some(h), Some(l)) => { out.push((h * 16 + l) as u8); i += 3; }
            (c, _, _) => { out.push(c); i += 1; }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// `name`, or `stem_1.ext`, `stem_2.ext`... so nothing is overwritten.
fn unique(dir: &Path, name: &str) -> PathBuf {
    let p = Path::new(name);
    let (stem, ext) = (p.file_stem().unwrap_or_default().to_string_lossy(), p.extension().map(|e| e.to_string_lossy()));
    let mut dst = dir.join(name);
    let mut i = 1;
    while dst.exists() {
        dst = dir.join(match &ext { Some(e) => format!("{stem}_{i}.{e}"), None => format!("{stem}_{i}") });
        i += 1;
    }
    dst
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_are_safe() {
        let n = |u: &str| file_name(&reqwest::Url::parse(u).unwrap());
        assert_eq!(n("https://x.org/files/My%20Film.mkv"), "My Film.mkv");
        assert_eq!(n("https://x.org/a/..%2F..%2Fetc%2Fpasswd"), "_.._etc_passwd");
        assert_eq!(n("https://x.org/"), "download");
        assert_eq!(n("https://x.org/.hidden"), "hidden");
        assert_eq!(clean_name("../../etc/passwd"), "_.._etc_passwd");
    }

    #[test]
    fn unique_never_overwrites() {
        let dir = std::env::temp_dir().join(format!("fafnir_unique_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("a.mp4"), b"").unwrap();
        assert_eq!(unique(&dir, "a.mp4"), dir.join("a_1.mp4"));
        assert_eq!(unique(&dir, "b.mp4"), dir.join("b.mp4"));
        let _ = std::fs::remove_dir_all(dir);
    }

    // Serves a file over plain HTTP, with Range support, so download + resume run end to end.
    async fn serve(body: &'static [u8]) -> String {
        use tokio::io::AsyncReadExt;
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let (mut s, _) = l.accept().await.unwrap();
                let mut buf = vec![0; 4096];
                let n = s.read(&mut buf).await.unwrap();
                let req = String::from_utf8_lossy(&buf[..n]).to_lowercase();
                let from = req.split("range: bytes=").nth(1).and_then(|r| r.split('-').next()?.parse::<usize>().ok());
                let (status, part) = match from { Some(f) => ("206 Partial Content", &body[f..]), None => ("200 OK", body) };
                let head = format!("HTTP/1.1 {status}\r\ncontent-length: {}\r\nconnection: close\r\n\r\n", part.len());
                s.write_all(head.as_bytes()).await.unwrap();
                s.write_all(part).await.unwrap();
            }
        });
        format!("http://{addr}/movie.mkv")
    }

    async fn wait(dl: &Arc<Downloads>, id: u64) -> Download {
        for _ in 0..100 {
            let d = dl.list().into_iter().find(|d| d.id == id).unwrap();
            if !matches!(d.state, State::Running | State::Retrying(_)) { return d; }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        panic!("download never finished");
    }

    #[tokio::test]
    async fn wrong_sha1_is_discarded() {
        let url = serve(b"poisoned").await;
        let dir = std::env::temp_dir().join(format!("fafnir_sha_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let dl = Arc::new(Downloads::default());
        let target = Target { incomplete: dir.clone(), root: dir.clone(), settings: Default::default(), sha1: Some([0; 20]) , alts: vec![] };
        let id = dl.start(Via::Http(reqwest::Client::new()), url.parse().unwrap(), None, target, Arc::default());
        assert!(matches!(wait(&dl, id).await.state, State::Failed(_)));
        assert!(!dir.join("movie.mkv.part").exists() && !dir.join("Fafnir/movie.mkv").exists());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn retries_a_busy_host() {
        use tokio::io::AsyncReadExt;
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move {
            for n in 0.. {
                let (mut s, _) = l.accept().await.unwrap();
                let _ = s.read(&mut [0; 4096]).await;
                let r: &[u8] = if n < 2 { b"HTTP/1.1 503 Busy\r\ncontent-length: 0\r\nconnection: close\r\n\r\n" } else { b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\nok" };
                s.write_all(r).await.unwrap();
            }
        });
        let dir = std::env::temp_dir().join(format!("fafnir_retry_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let dl = Arc::new(Downloads::default());
        let target = Target { incomplete: dir.clone(), root: dir.clone(), settings: Default::default(), sha1: None , alts: vec![] };
        let id = dl.start(Via::Http(reqwest::Client::new()), format!("http://{addr}/a.txt").parse().unwrap(), None, target, Arc::default());
        let d = wait(&dl, id).await;
        assert_eq!((d.state, d.tries, d.path.as_deref()), (State::Done, 2, Some("Fafnir/a.txt")));
        assert!(dir.join("Fafnir/a.txt").exists());
        assert!(dl.remove(id) && dl.list().is_empty());
        assert!(!dir.join("Fafnir/a.txt").exists(), "removing a download deletes its file");
        let _ = std::fs::remove_dir_all(dir);
    }

    // A Shareaza-like source: 503 Busy Queued with X-Queue twice on one keep-alive connection, then the file.
    #[tokio::test]
    async fn waits_in_a_gnutella_queue_on_one_connection() {
        use tokio::io::AsyncReadExt;
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            for n in 0..3 {
                let mut b = [0u8; 4096];
                let k = s.read(&mut b).await.unwrap();
                let req = String::from_utf8_lossy(&b[..k]).to_lowercase();
                assert!(req.contains("x-queue: 0.1"), "{req}");
                let r: &[u8] = if n < 2 { b"HTTP/1.1 503 Busy Queued\r\nX-Queue: position=2,length=5,limit=4,pollMin=0,pollMax=120,id=\"q\"\r\nContent-Length: 0\r\n\r\n" } else { b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok" };
                s.write_all(r).await.unwrap();
            }
            let _ = l.accept().await; // a second connection would mean the place was lost
            panic!("reconnected");
        });
        let dir = std::env::temp_dir().join(format!("fafnir_queue_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let dl = Arc::new(Downloads::default());
        let target = Target { incomplete: dir.clone(), root: dir.clone(), settings: Default::default(), sha1: None , alts: vec![] };
        let id = dl.start(Via::Http(reqwest::Client::new()), format!("http://{addr}/uri-res/N2R?urn:sha1:X").parse().unwrap(), Some("q.txt"), target, Arc::default());
        let d = wait(&dl, id).await;
        assert_eq!((d.state, d.tries), (State::Done, 0));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn falls_back_to_another_source() {
        let good = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = good.local_addr().unwrap();
        tokio::spawn(async move { let (mut s, _) = good.accept().await.unwrap(); let _ = tokio::io::AsyncReadExt::read(&mut s, &mut [0; 4096]).await; s.write_all(b"HTTP/1.1 200 OK\r\nserver: Shareaza 2.7.10.2\r\ncontent-length: 2\r\n\r\nok").await.unwrap(); });
        let dir = std::env::temp_dir().join(format!("fafnir_alts_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let dl = Arc::new(Downloads::default());
        let target = Target { incomplete: dir.clone(), root: dir.clone(), settings: Default::default(), sha1: None, alts: vec![format!("http://{addr}/b.txt").parse().unwrap()] };
        let id = dl.start(Via::Http(reqwest::Client::new()), "http://127.0.0.1:1/a.txt".parse().unwrap(), Some("a.txt"), target, Arc::default());
        let d = wait(&dl, id).await;
        assert_eq!((d.state, d.tries), (State::Done, 0));
        assert!(d.url.ends_with("/b.txt"));
        assert_eq!((d.sources, d.source, d.client.as_deref(), d.ended_at.is_some()), (2, 1, Some("Shareaza 2.7.10.2"), true));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn limiter_holds_the_rate() {
        let l = Limiter::default();
        l.set(64); // 64 KiB/s; first second's worth is free, the next 32 KiB should take ~0.5 s
        let t = std::time::Instant::now();
        for _ in 0..12 { l.take(8 * 1024).await; }
        let e = t.elapsed().as_secs_f64();
        assert!((0.4..1.0).contains(&e), "took {e}s");
    }

    #[tokio::test]
    async fn downloads_and_resumes() {
        let url = serve(b"0123456789abcdef").await;
        let dir = std::env::temp_dir().join(format!("fafnir_dl_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let inc = dir.join("inc");
        std::fs::create_dir_all(&inc).unwrap();
        std::fs::write(inc.join("movie.mkv.part"), b"0123").unwrap(); // left from an earlier attempt
        let mut settings = crate::settings::Settings { incomplete_dir: "inc".into(), ..Default::default() };
        settings.category_dirs.insert("video".into(), "Film".into());
        let dl = Arc::new(Downloads::default());
        let target = Target { incomplete: inc.clone(), root: dir.clone(), settings, sha1: Some(sha1_smol::Sha1::from(b"0123456789abcdef").digest().bytes()) , alts: vec![] };
        let id = dl.start(Via::Http(reqwest::Client::new()), url.parse().unwrap(), None, target, Arc::default());
        let d = wait(&dl, id).await;
        assert_eq!(d.state, State::Done);
        assert_eq!(std::fs::read(dir.join("Film/movie.mkv")).unwrap(), b"0123456789abcdef");
        assert!(!inc.join("movie.mkv.part").exists());
        let _ = std::fs::remove_dir_all(dir);
    }
}

/// reqwest's own text hides the cause ("error sending request"); add timeout / refused / reset from its sources.
fn error_chain(e: &dyn std::error::Error) -> String {
    let mut out = e.to_string();
    let mut src = e.source();
    while let Some(c) = src { out.push_str(": "); out.push_str(&c.to_string()); src = c.source(); }
    out
}
