//! Video in the browser and FrameFinder: play any video (formats the browser can't play are remuxed or
//! converted by ffmpeg on the fly), single frames for stepping, reference frames, and library scans.

use crate::{bad, App, Res};
use axum::{body::Body, extract::{Path as UrlPath, Query, State}, http::{header, StatusCode}, response::{IntoResponse, Response}, Json};
use framefinder_core as ff;
use serde::Deserialize;
use serde_json::{json, Value};
use std::{path::{Path, PathBuf}, process::Stdio, sync::{atomic::{AtomicBool, Ordering}, Arc, Mutex}};

/// A file inside the download root, from a library path; never outside it.
pub fn lib_path(app: &App, rel: &str) -> Result<PathBuf, (StatusCode, String)> {
    let rel = crate::settings::safe_subdir(rel).filter(|p| !p.as_os_str().is_empty()).ok_or_else(|| bad("not a file inside the download root"))?;
    let p = app.download_root.join(rel);
    if p.is_file() { Ok(p) } else { Err((StatusCode::NOT_FOUND, "no such file".into())) }
}

fn refs_dir(app: &App) -> PathBuf { app.data_dir.join("framefinder") }

#[derive(Deserialize)]
pub struct At { path: String, #[serde(default)] t: f64 }

/// Duration, frame rate, size, and whether the browser can play the file as it is.
pub async fn info(State(app): State<Arc<App>>, Query(q): Query<At>) -> Res {
    let p = lib_path(&app, &q.path)?;
    tokio::task::spawn_blocking(move || {
        let o = ff::cmd("ffprobe").args(["-v", "error", "-select_streams", "v:0", "-show_entries", "stream=codec_name,width,height:format=duration", "-of", "json"]).arg(&p).output()
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("ffprobe: {e}")))?;
        let v: Value = serde_json::from_slice(&o.stdout).unwrap_or_default();
        let s = &v["streams"][0];
        let codec = s["codec_name"].as_str().unwrap_or("");
        if codec.is_empty() { return Err(bad("no video stream in this file")); }
        let ext = p.extension().map(|e| e.to_string_lossy().to_lowercase()).unwrap_or_default();
        let direct = ["mp4", "m4v", "mov", "webm"].contains(&ext.as_str()) && ["h264", "vp8", "vp9", "av1"].contains(&codec);
        Ok(Json(json!({
            "duration": v["format"]["duration"].as_str().and_then(|d| d.parse::<f64>().ok()), "fps": ff::fps(&p),
            "width": s["width"], "height": s["height"], "codec": codec, "direct": direct,
        })))
    }).await.map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
}

/// The video from `t` seconds as fragmented MP4: H.264 is copied, anything else is converted.
/// Seeking means asking again with a new `t`.
pub async fn play(State(app): State<Arc<App>>, Query(q): Query<At>) -> Response {
    let p = match lib_path(&app, &q.path) { Ok(p) => p, Err(e) => return e.into_response() };
    let h264 = ff::cmd("ffprobe").args(["-v", "error", "-select_streams", "v:0", "-show_entries", "stream=codec_name", "-of", "csv=p=0"]).arg(&p).output()
        .is_ok_and(|o| String::from_utf8_lossy(&o.stdout).trim() == "h264");
    let mut c = tokio::process::Command::new("ffmpeg");
    c.args(["-v", "error", "-ss", &format!("{:.3}", q.t.max(0.0)), "-i"]).arg(&p).args(["-map", "0:v:0", "-map", "0:a:0?"]);
    if h264 { c.args(["-c:v", "copy"]); } else { c.args(["-c:v", "libx264", "-preset", "veryfast", "-crf", "23", "-pix_fmt", "yuv420p"]); }
    c.args(["-c:a", "aac", "-ac", "2", "-movflags", "frag_keyframe+empty_moov+default_base_moof", "-f", "mp4", "-"])
        .stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::null()).kill_on_drop(true); // closing the tab stops ffmpeg
    let mut child = match c.spawn() { Ok(c) => c, Err(e) => return (StatusCode::INTERNAL_SERVER_ERROR, format!("ffmpeg: {e}")).into_response() };
    let out = child.stdout.take().unwrap();
    // the child lives as long as the stream; dropping the body kills it
    let stream = futures::stream::unfold((tokio_util::io::ReaderStream::new(out), child), |(mut r, c)| async move {
        use futures::StreamExt;
        r.next().await.map(|x| (x, (r, c)))
    });
    ([(header::CONTENT_TYPE, "video/mp4"), (header::CACHE_CONTROL, "no-store")], Body::from_stream(stream)).into_response()
}

fn grab(p: &Path, t: f64, png: bool) -> Option<Vec<u8>> {
    let o = ff::cmd("ffmpeg").args(["-v", "error", "-ss", &format!("{:.3}", t.max(0.0)), "-i"]).arg(p)
        .args(["-frames:v", "1", "-f", "image2", "-c:v", if png { "png" } else { "mjpeg" }, "-"]).stdin(Stdio::null()).output().ok()?;
    (!o.stdout.is_empty()).then_some(o.stdout)
}

/// One frame as JPEG, for frame-by-frame stepping and result thumbnails.
pub async fn frame(State(app): State<Arc<App>>, Query(q): Query<At>) -> Response {
    let p = match lib_path(&app, &q.path) { Ok(p) => p, Err(e) => return e.into_response() };
    match tokio::task::spawn_blocking(move || grab(&p, q.t, false)).await.ok().flatten() {
        Some(b) => ([(header::CONTENT_TYPE, "image/jpeg")], b).into_response(),
        None => (StatusCode::NOT_FOUND, "no frame at that time").into_response(),
    }
}

// ---------- reference frames ----------

fn ref_name(s: &str) -> Option<String> {
    let n = Path::new(s).file_name()?.to_string_lossy().into_owned();
    (n == s && ff::has_ext(Path::new(&n), ff::IMG_EXT)).then_some(n)
}

pub async fn refs(State(app): State<Arc<App>>) -> Json<Value> {
    Json(json!(ff::ref_files(&refs_dir(&app)).iter().filter_map(|p| p.file_name()).map(|n| n.to_string_lossy().into_owned()).collect::<Vec<_>>()))
}

pub async fn ref_file(State(app): State<Arc<App>>, UrlPath(name): UrlPath<String>, req: axum::extract::Request) -> Response {
    use tower::ServiceExt;
    let Some(n) = ref_name(&name) else { return bad("bad name").into_response() };
    tower_http::services::ServeFile::new(refs_dir(&app).join(n)).oneshot(req).await.into_response()
}

pub async fn ref_delete(State(app): State<Arc<App>>, UrlPath(name): UrlPath<String>) -> StatusCode {
    match ref_name(&name) { Some(n) if std::fs::remove_file(refs_dir(&app).join(&n)).is_ok() => StatusCode::NO_CONTENT, _ => StatusCode::NOT_FOUND }
}

/// Uploads a reference picture (the body is the image file).
pub async fn ref_upload(State(app): State<Arc<App>>, UrlPath(name): UrlPath<String>, body: axum::body::Bytes) -> Res {
    let n = ref_name(&name).ok_or_else(|| bad("the file must be a png, jpg, bmp or webp picture"))?;
    image::load_from_memory(&body).map_err(|_| bad("that file isn't a picture"))?;
    std::fs::create_dir_all(refs_dir(&app)).and_then(|_| std::fs::write(refs_dir(&app).join(&n), &body)).map_err(|e| bad(format!("can't save it: {e}")))?;
    Ok(Json(json!({ "name": n })))
}

/// Saves the frame at `t` of a library video as a reference.
pub async fn ref_from_video(State(app): State<Arc<App>>, Json(q): Json<At>) -> Res {
    let p = lib_path(&app, &q.path)?;
    let dir = refs_dir(&app);
    let stem: String = p.file_stem().unwrap_or_default().to_string_lossy().chars().filter(|c| c.is_alphanumeric() || " -_".contains(*c)).take(60).collect();
    let name = format!("{stem} {:.2}s.png", q.t);
    let png = tokio::task::spawn_blocking(move || grab(&p, q.t, true)).await.ok().flatten().ok_or_else(|| bad("no frame at that time"))?;
    std::fs::create_dir_all(&dir).and_then(|_| std::fs::write(dir.join(&name), png)).map_err(|e| bad(format!("can't save it: {e}")))?;
    Ok(Json(json!({ "name": name })))
}

// ---------- scans ----------

/// One scan at a time, by hand or by auto-scan; auto-scan adds its rows to the last results.
#[derive(Default)]
pub struct Scan {
    running: bool, total: usize, rows: Vec<Value>, stop: Arc<AtomicBool>,
    /// Auto-scan: videos already checked (path, size, modified) under `sig` (reference frames and options).
    seen: std::collections::HashSet<(String, u64, u64)>, sig: String,
}
pub type Scans = Mutex<Scan>;

#[derive(Deserialize)]
pub struct ScanReq {
    paths: Vec<String>,
    /// Frames skipped between two checked frames.
    skip: u32,
    /// Score (percent) that counts as a match.
    threshold: f32,
    /// Delete each scanned video that matches (the page asks first). Faulty files are never deleted.
    #[serde(default)] delete: bool,
}

pub async fn scan_status(State(app): State<Arc<App>>) -> Json<Value> {
    let s = app.scan.lock().unwrap();
    Json(json!({ "running": s.running, "total": s.total, "rows": s.rows }))
}

pub async fn scan_stop(State(app): State<Arc<App>>) -> StatusCode { app.scan.lock().unwrap().stop.store(true, Ordering::Relaxed); StatusCode::NO_CONTENT }

pub async fn scan(State(app): State<Arc<App>>, Json(q): Json<ScanReq>) -> Res {
    let refs = ff::load_refs(&refs_dir(&app));
    if refs.is_empty() { return Err(bad("Add a reference frame first.")); }
    let files = q.paths.iter().map(|r| lib_path(&app, r).map(|p| (r.clone(), p))).collect::<Result<Vec<_>, _>>()?;
    let stop = {
        let mut s = app.scan.lock().unwrap();
        if s.running { return Err(bad("A scan is already running.")); }
        (s.running, s.total, s.rows, s.stop) = (true, files.len(), vec![], Arc::new(AtomicBool::new(false)));
        s.stop.clone()
    };
    let app2 = app.clone();
    tokio::task::spawn_blocking(move || {
        for (rel, p) in files {
            if stop.load(Ordering::Relaxed) { break; }
            let row = scan_one(&rel, &p, &refs, q.skip, q.threshold, q.delete, false);
            app2.scan.lock().unwrap().rows.push(row);
        }
        app2.scan.lock().unwrap().running = false;
    });
    Ok(Json(json!({ "started": true })))
}

/// Scans one video; with `delete`, a match is deleted from the disk. Faulty files are never deleted.
fn scan_one(rel: &str, p: &Path, refs: &[ff::Ref], skip: u32, threshold: f32, delete: bool, auto: bool) -> Value {
    let interval = (skip as f64 + 1.0) / ff::fps(p).unwrap_or(25.0);
    let row = ff::scan_video(p, refs, interval, Some(threshold));
    let matched = !row.faulty && row.score >= threshold;
    let deleted = delete && matched && std::fs::remove_file(p).is_ok();
    json!({ "path": rel, "score": row.score, "ref": row.best_ref, "at": row.at, "faulty": row.faulty, "note": row.note, "matched": matched, "deleted": deleted, "auto": auto })
}

/// Auto-scan: while it's on, every minute scans the Library videos not yet checked with the current
/// reference frames and options, and deletes the matches when auto-delete is on.
pub async fn auto_scan(app: Arc<App>) {
    loop {
        tokio::time::sleep(std::time::Duration::from_secs(if cfg!(test) { 1 } else { 60 })).await;
        let app = app.clone();
        let _ = tokio::task::spawn_blocking(move || auto_pass(&app)).await;
    }
}

fn auto_pass(app: &App) {
    let o = app.settings.lock().unwrap().framefinder.clone();
    if !o.auto_scan { return; }
    let names: Vec<String> = ff::ref_files(&refs_dir(app)).iter().filter_map(|p| p.file_name()).map(|n| n.to_string_lossy().into_owned()).collect();
    if names.is_empty() { return; }
    let sig = format!("{names:?} {} {} {}", o.skip, o.threshold, o.auto_delete);
    let now = g2::client::now();
    let todo: Vec<(String, (String, u64, u64))> = crate::library_files(app).into_iter()
        .filter(|f| f["category"] == "video" && f["modified"].as_u64().is_some_and(|m| now.saturating_sub(m) > 60)) // still being written
        .map(|f| { let rel = f["path"].as_str().unwrap_or_default().to_string(); (rel.clone(), (rel, f["size"].as_u64().unwrap_or(0), f["modified"].as_u64().unwrap_or(0))) })
        .collect();
    let (todo, stop) = {
        let mut s = app.scan.lock().unwrap();
        if s.running { return; }
        if s.sig != sig { s.seen.clear(); s.sig = sig; }
        let todo: Vec<_> = todo.into_iter().filter(|(_, k)| !s.seen.contains(k)).collect();
        if todo.is_empty() { return; }
        if s.rows.len() > 500 { s.rows.clear(); s.total = 0; } // shortcut: results kept in memory only, capped at about 500 rows
        s.running = true; s.total += todo.len(); s.stop = Arc::new(AtomicBool::new(false));
        (todo, s.stop.clone())
    };
    let refs = ff::load_refs(&refs_dir(app));
    for (rel, key) in todo {
        if stop.load(Ordering::Relaxed) { break; }
        let row = match lib_path(app, &rel) {
            Ok(p) => scan_one(&rel, &p, &refs, o.skip, o.threshold, o.auto_delete, true),
            Err(_) => { let mut s = app.scan.lock().unwrap(); s.total -= 1; continue; } // gone meanwhile
        };
        let mut s = app.scan.lock().unwrap();
        s.seen.insert(key);
        s.rows.push(row);
    }
    app.scan.lock().unwrap().running = false;
}

#[derive(Deserialize)]
pub struct Paths { paths: Vec<String> }

/// Deletes library files (the page confirms first).
pub async fn delete_files(State(app): State<Arc<App>>, Json(q): Json<Paths>) -> Res {
    let mut n = 0;
    for r in &q.paths { if lib_path(&app, r).is_ok_and(|p| std::fs::remove_file(p).is_ok()) { n += 1; } }
    Ok(Json(json!({ "deleted": n })))
}

#[cfg(test)]
mod tests {
    #[test]
    fn ref_names_stay_in_the_folder() {
        assert_eq!(super::ref_name("a b.png").as_deref(), Some("a b.png"));
        assert!(super::ref_name("../x.png").is_none() && super::ref_name("x.txt").is_none() && super::ref_name("a/b.png").is_none());
    }
}
