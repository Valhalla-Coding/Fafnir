//! Fafnir's Gnutella leaf, for G2 or (with `g1`) classic Gnutella: one hub connection, searches,
//! and hits that can be fetched over HTTP. It sends no query routing table and answers no searches,
//! so it shares nothing. In share mode it only reports a library size (pong, LNI /LS).

use g2::{Packet, client::{Hit, handshake, parse_gwc, parse_qh2}, g1};
use serde_json::{Value, json};
use std::{collections::HashMap, sync::Mutex, time::Duration};
use tokio::{io::{AsyncReadExt, AsyncWriteExt}, sync::mpsc, time::timeout};

/// Shareaza's leaf defaults (Settings.cpp): Gnutella2.NumHubs 2, Gnutella1.NumHubs 3, Gnutella.HostCacheSize 1024.
const G2_HUBS: usize = 2;
const G1_HUBS: usize = 3;
const HOST_CACHE: usize = 1024;

struct Link { addr: String, agent: String, tx: mpsc::Sender<Vec<u8>> }

#[derive(Default)]
pub struct G2 {
    g1: bool,
    links: Mutex<Vec<Link>>,
    /// Hosts to try, newest first: from caches, saved lists and handshake X-Try headers.
    known: std::sync::Arc<Mutex<std::collections::VecDeque<String>>>,
    /// One connecting round at a time.
    busy: tokio::sync::Mutex<()>,
    searches: std::sync::Arc<Mutex<HashMap<[u8; 16], (String, Vec<Hit>)>>>,
    /// G2 only: the UDP hub walk, started with the first search.
    udp: tokio::sync::OnceCell<Option<std::sync::Arc<crate::g2udp::Udp>>>,
    /// Result hosts checked once with a TCP connect through the tunnel: None = checking, Some(false) = offline.
    reach: std::sync::Arc<Mutex<HashMap<std::net::SocketAddrV4, Option<bool>>>>,
}

/// Source checks at once; each is one TCP connect, closed right away.
static PROBES: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(32);

/// Library size shown to hubs: files << 32 | KB. 0 unless share mode is on; set by the keeper in main.rs.
pub static SHOWN: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

fn shown() -> (u32, u32) { let v = SHOWN.load(std::sync::atomic::Ordering::Relaxed); ((v >> 32) as u32, v as u32) }

/// Shareaza's leaf LNI (G2Neighbour.cpp CreateLNIPacket): address 0 (we accept nothing), vendor, library status, firewalled.
fn lni() -> Packet {
    let (files, kb) = shown();
    Packet::new("LNI").child(Packet::new("NA").with_payload(vec![0; 6])).child(Packet::new("V").with_payload(b"FAFN".to_vec()))
        .child(Packet::new("LS").with_payload([files.to_be_bytes(), kb.to_be_bytes()].concat())).child(Packet::new("FW"))
}

const AGENT: &str = concat!("Fafnir ", env!("CARGO_PKG_VERSION"));

impl G2 {
    pub fn g1() -> Self { Self { g1: true, ..Default::default() } }

    fn net(&self) -> &'static str { if self.g1 { "Gnutella" } else { "G2" } }

    fn file(&self, data_dir: &std::path::Path) -> std::path::PathBuf { data_dir.join(if self.g1 { "hosts-g1.txt" } else { "hosts-g2.txt" }) }

    /// Open connections, as "ip:port (agent)".
    pub fn hubs(&self) -> Vec<String> {
        let mut l = self.links.lock().unwrap();
        l.retain(|k| !k.tx.is_closed());
        l.iter().map(|k| format!("{} ({})", k.addr, k.agent)).collect()
    }

    fn keep(&self) -> usize { if self.g1 { G1_HUBS } else { G2_HUBS } }

    fn learn(&self, hosts: impl IntoIterator<Item = String>) { learn(&self.known, hosts) }

    /// Tops up to Shareaza's hub count (G2 2, G1 3). Called every few seconds while the connection guard allows traffic,
    /// and before a search when nothing is open.
    pub async fn maintain(&self, settings: &crate::settings::Settings, http: &reqwest::Client, data_dir: &std::path::Path) -> Result<(), String> {
        let Ok(_round) = self.busy.try_lock() else { return Ok(()) };
        if self.hubs().len() >= self.keep() { return Ok(()); }
        if self.known.lock().unwrap().is_empty() {
            let saved = std::fs::read_to_string(self.file(data_dir)).unwrap_or_default();
            self.learn(saved.lines().rev().map(str::to_string));
        }
        if self.known.lock().unwrap().is_empty() { self.learn(self.from_caches(http).await); }
        if self.known.lock().unwrap().is_empty() { return Err(format!("No {} host list could be fetched from the web caches.", self.net())); }
        // try a few hosts at once; each answer can teach more hosts (X-Try)
        for _ in 0..5 {
            let want = self.keep().saturating_sub(self.hubs().len());
            if want == 0 { break; }
            let open: Vec<String> = self.links.lock().unwrap().iter().map(|k| k.addr.clone()).collect();
            let batch: Vec<String> = { let mut k = self.known.lock().unwrap(); let mut b = vec![]; while b.len() < want * 3 { match k.pop_front() { Some(h) if !open.contains(&h) => b.push(h), Some(_) => {}, None => break } } b };
            if batch.is_empty() { break; }
            let tried = futures::future::join_all(batch.iter().map(|h| self.connect(settings, h.clone()))).await;
            for (h, ok) in batch.into_iter().zip(tried) { if ok { self.known.lock().unwrap().push_back(h); } } // good hosts stay, at the back
        }
        let all: Vec<String> = self.links.lock().unwrap().iter().map(|k| k.addr.clone()).chain(self.known.lock().unwrap().iter().cloned()).collect();
        let _ = std::fs::write(self.file(data_dir), all.join("\n"));
        if self.hubs().is_empty() { self.learn(self.from_caches(http).await); return Err(format!("No {} host accepted a connection yet; still trying.", self.net())); }
        Ok(())
    }

    async fn from_caches(&self, http: &reqwest::Client) -> Vec<String> {
        // G1's own caches have mostly died; after them, ask the G2 caches for G1 hosts, then for G2 hubs
        // (Shareaza hubs often run Gnutella too, and answer a G1 handshake on the same port).
        let sources: Vec<(&str, &str)> = if self.g1 {
            g2::G1_CACHES.iter().chain(g2::CACHES).map(|c| (*c, "gnutella")).chain(g2::CACHES.iter().map(|c| (*c, "gnutella2"))).collect()
        } else { g2::CACHES.iter().map(|c| (*c, "gnutella2")).collect() };
        let mut hosts = vec![];
        for (c, net) in sources {
            let url = format!("{c}?get=1&net={net}&client=FAFN&version={}", env!("CARGO_PKG_VERSION"));
            if let Ok(Ok(r)) = timeout(Duration::from_secs(10), http.get(&url).send()).await {
                hosts.extend(parse_gwc(&r.text().await.unwrap_or_default()));
            }
            if hosts.len() >= 20 { break; }
        }
        hosts
    }

    /// One connection attempt; on success the link is kept and read in the background.
    async fn connect(&self, settings: &crate::settings::Settings, hub: String) -> bool {
        let Ok(Ok(mut s)) = timeout(Duration::from_secs(8), crate::net::connect(settings, &hub)).await else { return false };
        let mut tries = vec![];
        let shaken = timeout(Duration::from_secs(10), handshake(&mut s, AGENT, !self.g1, &mut tries)).await;
        self.learn(tries);
        let Ok(Ok((rest, agent))) = shaken else { return false };
        let (tx, mut rx) = mpsc::channel::<Vec<u8>>(64);
        let (mut rd, mut wr) = tokio::io::split(s);
        let g2 = !self.g1;
        tokio::spawn(async move {
            // G2: LNI on connect and every 60 s, like Shareaza (Gnutella2.LNIPeriod)
            let mut lni_tick = tokio::time::interval(Duration::from_secs(60));
            loop {
                let b = tokio::select! {
                    b = rx.recv() => match b { Some(b) => b, None => break },
                    _ = lni_tick.tick(), if g2 => lni().encode(),
                };
                if wr.write_all(&b).await.is_err() { break; }
            }
        });
        let (searches, pong, is_g1, known) = (self.searches.clone(), tx.clone(), self.g1, self.known.clone());
        tokio::spawn(async move {
            let mut buf = rest;
            let add = |guid, hits: Vec<Hit>| if let Some(s) = searches.lock().unwrap().get_mut(&guid) { s.1.extend(hits); };
            loop {
                while is_g1 {
                    match g1::Msg::decode(&buf) {
                        Ok(Some((m, used))) => {
                            buf.drain(..used);
                            match m.kind {
                                g1::PING => { let _ = pong.send({ let (f, k) = shown(); g1::pong(&m, f, k).encode() }).await; }
                                g1::HIT => add(m.guid, g1::parse_hits(&m)),
                                _ => {}
                            }
                        }
                        Ok(None) => break,
                        Err(_) => return,
                    }
                }
                while !is_g1 {
                    match Packet::decode(&buf) {
                        Ok(Some((p, used))) => {
                            buf.drain(..used);
                            match p.name.as_slice() {
                                b"PI" => { let _ = pong.send(Packet::new("PO").encode()).await; }
                                b"QH2" => if let Some((guid, hits)) = parse_qh2(&p) { add(guid, hits) },
                                b"KHL" => learn(&known, khl_hubs(&p)), // the hub's neighbours and cached hubs, as Shareaza learns them
                                _ => {}
                            }
                        }
                        Ok(None) => break,
                        Err(_) => return, // garbage: drop the hub, the keeper connects another
                    }
                }
                let mut b = [0u8; 16384];
                match rd.read(&mut b).await { Ok(0) | Err(_) => return, Ok(n) => buf.extend(&b[..n]) }
            }
        });
        self.links.lock().unwrap().push(Link { addr: hub, agent, tx });
        true
    }

    /// Sends the query to every open connection; connects first if none is open.
    pub async fn search(&self, settings: &crate::settings::Settings, http: &reqwest::Client, data_dir: &std::path::Path, text: &str) -> Result<String, String> {
        if self.hubs().is_empty() { self.maintain(settings, http, data_dir).await?; }
        let guid = random_guid();
        self.searches.lock().unwrap().insert(guid, (text.to_string(), vec![]));
        let msg = if self.g1 { g1::query(text, guid).encode() } else { g2::query(text, guid).encode() };
        let txs: Vec<_> = self.links.lock().unwrap().iter().map(|k| k.tx.clone()).collect();
        let mut sent = 0;
        for tx in txs { if tx.send(msg.clone()).await.is_ok() { sent += 1; } }
        // G2 also walks hubs over UDP, as Shareaza does. Not through a proxy: SOCKS4 and HTTP proxies carry no UDP.
        let walking = !self.g1 && settings.mode == crate::settings::Mode::None;
        if walking {
            let searches = self.searches.clone();
            let udp = self.udp.get_or_init(|| async move { crate::g2udp::Udp::start(searches).await.ok() }).await;
            if let Some(udp) = udp {
                let open: Vec<String> = self.links.lock().unwrap().iter().map(|k| k.addr.clone()).collect();
                let start = open.into_iter().chain(self.known.lock().unwrap().iter().cloned()).filter_map(|h| h.parse().ok()).collect();
                tokio::spawn(udp.clone().walk(guid, text.to_string(), start));
            }
        }
        if sent == 0 && !walking { return Err(format!("Every {} connection closed; reconnecting, try again shortly.", self.net())); }
        Ok(hex(&guid))
    }

    pub fn results(&self, id: &str) -> Option<Value> {
        let guid = unhex(id)?;
        let s = self.searches.lock().unwrap();
        let (q, hits) = s.get(&guid)?;
        let reach = self.reach.lock().unwrap();
        let online = |h: &Hit| if h.download_url().is_some() { reach.get(&h.addr).copied().flatten() } else { Some(false) };
        // every source of one file (same SHA-1; a hit without one is its own file), one per address
        let mut files: HashMap<[u8; 20], HashMap<std::net::SocketAddrV4, &Hit>> = HashMap::new();
        for h in hits { if let Some(k) = h.sha1 { files.entry(k).or_default().entry(h.addr).or_insert(h); } }
        let file = |h: &Hit| {
            let srcs: Vec<&Hit> = match h.sha1 { Some(k) => files[&k].values().copied().collect(), None => vec![h] };
            let up: Vec<&&Hit> = srcs.iter().filter(|s| online(s) == Some(true)).collect();
            let free = up.iter().filter(|s| !s.peer.busy).count();
            let unchecked = srcs.iter().filter(|s| online(s).is_none()).count();
            let health = health(up.len(), free, unchecked);
            json!({ "sources": srcs.len(), "online_sources": up.len(), "unchecked_sources": unchecked, "firewalled_sources": srcs.iter().filter(|s| s.download_url().is_none()).count(), "health": health })
        };
        Some(json!({
            "query": q,
            "hubs": self.hubs(),
            "walked": self.udp.get().and_then(|u| u.as_ref()).and_then(|u| u.walked(&guid)),
            "hits": hits.iter().enumerate().map(|(i, h)| {
                let mut v = json!({
                    "i": i, "name": h.name, "size": h.size, "from": h.addr.to_string(), "downloadable": h.download_url().is_some(), "url": h.download_url(),
                    "online": reach.get(&h.addr).copied().flatten(), "found": h.found,
                    "client": h.peer.vendor, "busy": h.peer.busy, "stable": h.peer.stable, "speed": (h.peer.speed > 0).then_some(h.peer.speed as u64 * 125),
                    "slots": h.peer.slots, "queued": h.peer.queued, "cached": h.peer.cached, "partial": h.peer.partial,
                });
                v.as_object_mut().unwrap().extend(file(h).as_object().unwrap().clone());
                v
            }).collect::<Vec<_>>(),
        }))
    }

    /// Checks each new downloadable host in a search once: can we open a TCP connection to it (through the tunnel or proxy)?
    /// Hosts that can't be reached are shown as offline. The connection is closed without a request.
    pub fn probe(&self, settings: &crate::settings::Settings, id: &str) {
        let Some(guid) = unhex(id) else { return };
        let new: Vec<std::net::SocketAddrV4> = {
            let s = self.searches.lock().unwrap();
            let Some((_, hits)) = s.get(&guid) else { return };
            let mut reach = self.reach.lock().unwrap();
            if reach.len() > 20_000 { reach.clear(); }
            // only hosts not seen before; a host already checked keeps its answer
            hits.iter().filter(|h| h.download_url().is_some()).filter_map(|h| match reach.entry(h.addr) {
                std::collections::hash_map::Entry::Vacant(e) => { e.insert(None); Some(h.addr) }
                std::collections::hash_map::Entry::Occupied(_) => None,
            }).collect()
        };
        for a in new {
            let (reach, settings) = (self.reach.clone(), settings.clone());
            tokio::spawn(async move {
                let Ok(_slot) = PROBES.acquire().await else { return };
                let ok = matches!(timeout(Duration::from_secs(10), crate::net::connect(&settings, &a.to_string())).await, Ok(Ok(_)));
                reach.lock().unwrap().insert(a, Some(ok));
            });
        }
    }

    /// Every reachable source of the same file (same SHA-1) in that search, one per address, those that answered a check first.
    pub fn sources(&self, id: &str, hit: &Hit) -> Vec<reqwest::Url> {
        let (Some(guid), Some(sha1)) = (unhex(id), hit.sha1) else { return vec![] };
        let s = self.searches.lock().unwrap();
        let Some((_, hits)) = s.get(&guid) else { return vec![] };
        let mut seen = std::collections::HashSet::new();
        let reach = self.reach.lock().unwrap();
        let mut v: Vec<(&Hit, Option<bool>)> = hits.iter().filter(|h| h.sha1 == Some(sha1) && seen.insert(h.addr)).map(|h| (h, reach.get(&h.addr).copied().flatten())).collect();
        v.sort_by_key(|(_, r)| match r { Some(true) => 0, None => 1, Some(false) => 2 });
        v.into_iter().filter_map(|(h, _)| h.download_url()?.parse().ok()).collect()
    }

    pub fn hit(&self, id: &str, i: usize) -> Option<Hit> {
        self.searches.lock().unwrap().get(&unhex(id)?)?.1.get(i).cloned()
    }
}

fn learn(known: &Mutex<std::collections::VecDeque<String>>, hosts: impl IntoIterator<Item = String>) {
    let mut k = known.lock().unwrap();
    for h in hosts { if !k.contains(&h) { k.push_front(h); } }
    k.truncate(HOST_CACHE);
}

/// KHL children NH (neighbour hub) and CH (cached hub): payload starts with IPv4 (4 bytes) and port (2 bytes, LE).
fn khl_hubs(p: &Packet) -> Vec<String> {
    p.children.iter().filter(|c| c.name == b"NH" || c.name == b"CH").filter(|c| c.payload.len() >= 6)
        .map(|c| format!("{}.{}.{}.{}:{}", c.payload[0], c.payload[1], c.payload[2], c.payload[3], u16::from_le_bytes([c.payload[4], c.payload[5]])))
        .collect()
}

fn random_guid() -> [u8; 16] {
    use std::hash::{BuildHasher, Hasher};
    let half = || { let mut h = std::collections::hash_map::RandomState::new().build_hasher(); h.write_u128(std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_nanos()); h.finish().to_le_bytes() };
    let (a, b) = (half(), half());
    let mut g = [0u8; 16];
    g[..8].copy_from_slice(&a);
    g[8..].copy_from_slice(&b);
    g
}

fn hex(b: &[u8]) -> String { b.iter().map(|x| format!("{x:02x}")).collect() }

fn unhex(s: &str) -> Option<[u8; 16]> {
    if s.len() != 32 { return None; }
    let v: Option<Vec<u8>> = (0..16).map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).ok()).collect();
    v?.try_into().ok()
}

/// File health, 0 dead to 4 great: how likely a download is to start, from the sources that answered a check.
/// `free` counts online sources that do not say they are busy; `unchecked` ones may still turn out online.
pub fn health(online: usize, free: usize, unchecked: usize) -> u8 {
    match (online, free) {
        (o, f) if o >= 3 || (o >= 2 && f >= 1) => 4,
        (o, f) if o >= 2 || f >= 1 => 3,
        (1, _) => 2,
        _ if unchecked > 0 => 1,
        _ => 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // A fake hub: accepts the handshake, pings, and answers the first query with one hit.
    #[tokio::test]
    async fn search_through_a_hub() {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap().to_string();
        tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            let mut b = vec![0u8; 4096];
            let _ = s.read(&mut b).await.unwrap();
            s.write_all(b"GNUTELLA/0.6 200 OK\r\nContent-Type: application/x-gnutella2\r\nUser-Agent: FakeHub\r\n\r\n").await.unwrap();
            let n = s.read(&mut b).await.unwrap(); // our final 200, maybe with the query right behind it
            let mut got = b[..n].to_vec();
            s.write_all(&Packet::new("PI").encode()).await.unwrap();
            let q = loop {
                if let Some(i) = got.windows(4).position(|w| w == b"\r\n\r\n") { got.drain(..i + 4); }
                if let Ok(Some((p, _))) = Packet::decode(&got) { if p.name == b"Q2" { break p; } }
                let n = s.read(&mut b).await.unwrap();
                got.extend(&b[..n]);
            };
            let mut qh2 = Packet::new("QH2")
                .child(Packet::new("NA").with_payload(vec![8, 8, 4, 4, 0x1A, 0xE1]))
                .child(Packet::new("H").child(Packet::new("URN").with_payload([b"sha1\0".to_vec(), vec![3; 20]].concat()))
                    .child(Packet::new("SZ").with_payload(42u32.to_le_bytes().to_vec())).child(Packet::new("DN").with_payload(b"hit.mkv".to_vec())));
            qh2.payload = [vec![0], q.payload.clone()].concat();
            s.write_all(&qh2.encode()).await.unwrap();
            tokio::time::sleep(Duration::from_secs(2)).await;
        });
        let g = G2::default();
        assert!(g.connect(&Default::default(), addr).await);
        let tx = g.links.lock().unwrap()[0].tx.clone();
        let guid = random_guid();
        g.searches.lock().unwrap().insert(guid, ("hit".into(), vec![]));
        tx.send(g2::query("hit", guid).encode()).await.unwrap();
        for _ in 0..50 {
            if let Some(r) = g.results(&hex(&guid)) { if r["hits"].as_array().unwrap().len() == 1 {
                assert_eq!(r["hits"][0]["name"], "hit.mkv");
                assert_eq!(r["hits"][0]["downloadable"], true);
                assert!(g.hubs()[0].contains("FakeHub"));
                return;
            } }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("no hit arrived");
    }

    #[tokio::test]
    async fn search_through_a_g1_ultrapeer() {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap().to_string();
        tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            let mut b = vec![0u8; 4096];
            let n = s.read(&mut b).await.unwrap();
            assert!(!String::from_utf8_lossy(&b[..n]).contains("gnutella2"));
            s.write_all(b"GNUTELLA/0.6 200 OK\r\nUser-Agent: FakeUP\r\n\r\n").await.unwrap();
            let mut got = vec![];
            s.write_all(&g1::Msg { guid: [7; 16], kind: g1::PING, ttl: 1, hops: 0, payload: vec![] }.encode()).await.unwrap();
            let mut pong_seen = false;
            let q = loop {
                let n = s.read(&mut b).await.unwrap();
                got.extend(&b[..n]);
                if let Some(i) = got.windows(4).position(|w| w == b"\r\n\r\n") { got.drain(..i + 4); }
                let mut q = None;
                while let Ok(Some((m, used))) = g1::Msg::decode(&got) {
                    got.drain(..used);
                    if m.kind == g1::PONG { pong_seen = true; }
                    if m.kind == g1::QUERY { q = Some(m); }
                }
                if let Some(q) = q { break q; }
            };
            let mut p = vec![1u8, 0xCA, 0x18, 8, 8, 4, 4, 0, 0, 0, 0];
            p.extend([3u32.to_le_bytes(), 42u32.to_le_bytes()].concat());
            p.extend(b"hit.mkv\0\0GTKG\x02\x00\x00");
            p.extend([9u8; 16]);
            s.write_all(&g1::Msg { guid: q.guid, kind: g1::HIT, ttl: 3, hops: 1, payload: p }.encode()).await.unwrap();
            pong_seen = pong_seen || { let n = s.read(&mut b).await.unwrap_or(0); g1::Msg::decode(&b[..n]).ok().flatten().is_some_and(|(m, _)| m.kind == g1::PONG) };
            assert!(pong_seen);
            tokio::time::sleep(Duration::from_secs(2)).await;
        });
        let g = G2::g1();
        assert!(g.connect(&Default::default(), addr).await);
        let tx = g.links.lock().unwrap()[0].tx.clone();
        let guid = random_guid();
        g.searches.lock().unwrap().insert(guid, ("hit".into(), vec![]));
        tx.send(g1::query("hit", guid).encode()).await.unwrap();
        for _ in 0..50 {
            if let Some(r) = g.results(&hex(&guid)) { if r["hits"].as_array().unwrap().len() == 1 {
                assert_eq!(r["hits"][0]["name"], "hit.mkv");
                assert_eq!(r["hits"][0]["from"], "8.8.4.4:6346");
                assert_eq!(r["hits"][0]["downloadable"], true); // no SHA-1, so /get/<index>/<name>
                return;
            } }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("no hit arrived");
    }

    // A refusing hub that points elsewhere (X-Try-Hubs) still leads the keeper to a working one, and both are saved.
    #[tokio::test]
    async fn maintain_follows_x_try() {
        let good = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let good_addr = good.local_addr().unwrap().to_string();
        tokio::spawn(async move { loop {
            let (mut s, _) = good.accept().await.unwrap();
            let _ = s.read(&mut [0u8; 4096]).await;
            let _ = s.write_all(b"GNUTELLA/0.6 200 OK\r\nContent-Type: application/x-gnutella2\r\nUser-Agent: Good\r\n\r\n").await;
            tokio::spawn(async move { let _ = s.read(&mut [0u8; 4096]).await; tokio::time::sleep(Duration::from_secs(5)).await; });
        } });
        let full = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let full_addr = full.local_addr().unwrap().to_string();
        let hint = good_addr.clone();
        tokio::spawn(async move { loop {
            let (mut s, _) = full.accept().await.unwrap();
            let _ = s.read(&mut [0u8; 4096]).await;
            let _ = s.write_all(format!("GNUTELLA/0.6 503 Full\r\nX-Try-Hubs: {hint} 2026-12-08T10:00Z\r\n\r\n").as_bytes()).await;
        } });
        let dir = std::env::temp_dir().join(format!("fafnir_keep_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let g = G2::default();
        g.learn([full_addr]);
        let _ = g.maintain(&Default::default(), &reqwest::Client::new(), &dir).await;
        assert_eq!(g.hubs(), [format!("{good_addr} (Good)")]);
        assert!(std::fs::read_to_string(dir.join("hosts-g2.txt")).unwrap().contains(&good_addr));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn probe_marks_unreachable_sources_offline() {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let up = match l.local_addr().unwrap() { std::net::SocketAddr::V4(a) => a, _ => unreachable!() };
        let down: std::net::SocketAddrV4 = "127.0.0.1:1".parse().unwrap();
        let hit = |addr: std::net::SocketAddrV4| Hit { name: "f".into(), size: None, sha1: Some([7; 20]), addr, firewalled: false, url: Some(format!("http://{addr}/f")), index: None, peer: Default::default(), found: 0 };
        let g = G2::default();
        let guid = random_guid();
        g.searches.lock().unwrap().insert(guid, ("f".into(), vec![hit(up), hit(down)]));
        g.probe(&Default::default(), &hex(&guid));
        for _ in 0..50 {
            g.probe(&Default::default(), &hex(&guid)); // the page polls, and every poll probes: answers must survive it
            let r = g.results(&hex(&guid)).unwrap();
            if !r["hits"][0]["online"].is_null() && !r["hits"][1]["online"].is_null() {
                assert_eq!((r["hits"][0]["online"].as_bool(), r["hits"][1]["online"].as_bool()), (Some(true), Some(false)));
                // both are sources of one file: 2 sources, 1 online and not busy
                assert_eq!((r["hits"][1]["sources"].as_u64(), r["hits"][1]["online_sources"].as_u64(), r["hits"][1]["health"].as_u64()), (Some(2), Some(1), Some(3)));
                assert_eq!((health(0, 0, 0), health(0, 0, 4), health(1, 0, 0), health(3, 0, 0)), (0, 1, 2, 4));
                return;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        panic!("probe never finished");
    }

    #[test]
    fn khl_lists_hubs() {
        let p = Packet::new("KHL").child(Packet::new("NH").with_payload(vec![1, 2, 3, 4, 0xBA, 0x18])).child(Packet::new("CH").with_payload(vec![5, 6, 7, 8, 0xBA, 0x18, 0, 0, 0, 0])).child(Packet::new("TS"));
        assert_eq!(khl_hubs(&p), ["1.2.3.4:6330", "5.6.7.8:6330"]);
    }

    #[test]
    fn guid_hex_round_trip_and_randomness() {
        let g = random_guid();
        assert_eq!(unhex(&hex(&g)), Some(g));
        assert_ne!(random_guid(), g);
        assert!(unhex("zz").is_none());
    }

    #[test]
    fn share_mode_shows_size_only() {
        super::SHOWN.store(12 << 32 | 3000, std::sync::atomic::Ordering::Relaxed);
        let lni = super::lni();
        assert_eq!(lni.get("LS").unwrap().payload, [0, 0, 0, 12, 0, 0, 0x0B, 0xB8]); // big-endian, as Shareaza writes it
        assert_eq!(lni.get("NA").unwrap().payload, [0; 6]); // still no address to connect to
        assert!(lni.get("FW").is_some());
        let ping = g1::Msg { guid: [7; 16], kind: g1::PING, ttl: 1, hops: 1, payload: vec![] };
        let (f, k) = super::shown();
        assert_eq!(g1::pong(&ping, f, k).payload, [0, 0, 0, 0, 0, 0, 12, 0, 0, 0, 0xB8, 0x0B, 0, 0]);
        super::SHOWN.store(0, std::sync::atomic::Ordering::Relaxed);
    }
}
