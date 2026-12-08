//! Fafnir's Gnutella leaf, for G2 or (with `g1`) classic Gnutella: one hub connection, searches,
//! and hits that can be fetched over HTTP. It sends no query routing table and answers no searches,
//! so it shares nothing.

use g2::{Packet, client::{Hit, handshake, parse_gwc, parse_qh2}, g1};
use serde_json::{Value, json};
use std::{collections::HashMap, sync::Mutex, time::Duration};
use tokio::{io::{AsyncReadExt, AsyncWriteExt}, sync::mpsc, time::timeout};

#[derive(Default)]
pub struct G2 {
    g1: bool,
    link: tokio::sync::Mutex<Option<mpsc::Sender<Vec<u8>>>>,
    hub: Mutex<Option<String>>,
    searches: std::sync::Arc<Mutex<HashMap<[u8; 16], (String, Vec<Hit>)>>>,
}

const AGENT: &str = concat!("Fafnir ", env!("CARGO_PKG_VERSION"));

impl G2 {
    pub fn g1() -> Self { Self { g1: true, ..Default::default() } }

    fn net(&self) -> &'static str { if self.g1 { "Gnutella" } else { "G2" } }

    pub fn hub(&self) -> Option<String> { self.hub.lock().unwrap().clone() }

    /// Returns a sender to a live hub, connecting first if needed.
    async fn link(&self, settings: &crate::settings::Settings, http: &reqwest::Client) -> Result<mpsc::Sender<Vec<u8>>, String> {
        let mut link = self.link.lock().await;
        if let Some(tx) = link.as_ref().filter(|tx| !tx.is_closed()) { return Ok(tx.clone()); }
        let mut hubs = vec![];
        // G1's own caches have mostly died; after them, ask the G2 caches for G1 hosts, then for G2 hubs
        // (Shareaza hubs often run Gnutella too, and answer a G1 handshake on the same port).
        let sources: Vec<(&str, &str)> = if self.g1 {
            g2::G1_CACHES.iter().chain(g2::CACHES).map(|c| (*c, "gnutella")).chain(g2::CACHES.iter().map(|c| (*c, "gnutella2"))).collect()
        } else { g2::CACHES.iter().map(|c| (*c, "gnutella2")).collect() };
        for (c, net) in sources {
            let url = format!("{c}?get=1&net={net}&client=FAFN&version={}", env!("CARGO_PKG_VERSION"));
            if let Ok(Ok(r)) = timeout(Duration::from_secs(10), http.get(&url).send()).await {
                hubs.extend(parse_gwc(&r.text().await.unwrap_or_default()));
            }
            if hubs.len() >= 10 { break; }
        }
        if hubs.is_empty() { return Err(format!("No {} host list could be fetched from the web caches.", self.net())); }
        hubs.dedup();
        let tx = self.connect_any(settings, hubs).await?;
        *link = Some(tx.clone());
        Ok(tx)
    }

    async fn connect_any(&self, settings: &crate::settings::Settings, hubs: Vec<String>) -> Result<mpsc::Sender<Vec<u8>>, String> {
        for hub in hubs {
            let Ok(Ok(mut s)) = timeout(Duration::from_secs(8), crate::net::connect(settings, &hub)).await else { continue };
            let Ok(Ok((rest, agent))) = timeout(Duration::from_secs(10), handshake(&mut s, AGENT, !self.g1)).await else { continue };
            *self.hub.lock().unwrap() = Some(format!("{hub} ({agent})"));
            let (tx, mut rx) = mpsc::channel::<Vec<u8>>(64);
            let (mut rd, mut wr) = tokio::io::split(s);
            tokio::spawn(async move { while let Some(b) = rx.recv().await { if wr.write_all(&b).await.is_err() { break; } } });
            let (searches, pong, is_g1) = (self.searches.clone(), tx.clone(), self.g1);
            tokio::spawn(async move {
                let mut buf = rest;
                let add = |guid, hits: Vec<Hit>| if let Some(s) = searches.lock().unwrap().get_mut(&guid) { s.1.extend(hits); };
                loop {
                    while is_g1 {
                        match g1::Msg::decode(&buf) {
                            Ok(Some((m, used))) => {
                                buf.drain(..used);
                                match m.kind {
                                    g1::PING => { let _ = pong.send(g1::pong(&m).encode()).await; }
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
                                    _ => {}
                                }
                            }
                            Ok(None) => break,
                            Err(_) => return, // garbage: drop the hub, the next search reconnects
                        }
                    }
                    let mut b = [0u8; 16384];
                    match rd.read(&mut b).await { Ok(0) | Err(_) => return, Ok(n) => buf.extend(&b[..n]) }
                }
            });
            return Ok(tx);
        }
        Err(format!("No {} host accepted a connection.", self.net()))
    }

    pub async fn search(&self, settings: &crate::settings::Settings, http: &reqwest::Client, text: &str) -> Result<String, String> {
        let tx = self.link(settings, http).await?;
        let guid = random_guid();
        self.searches.lock().unwrap().insert(guid, (text.to_string(), vec![]));
        tx.send(if self.g1 { g1::query(text, guid).encode() } else { g2::query(text, guid).encode() }).await.map_err(|_| "the hub connection closed".to_string())?;
        Ok(hex(&guid))
    }

    pub fn results(&self, id: &str) -> Option<Value> {
        let guid = unhex(id)?;
        let s = self.searches.lock().unwrap();
        let (q, hits) = s.get(&guid)?;
        Some(json!({
            "query": q,
            "hub": self.hub(),
            "hits": hits.iter().enumerate().map(|(i, h)| json!({
                "i": i, "name": h.name, "size": h.size, "from": h.addr.to_string(), "downloadable": h.download_url().is_some(),
            })).collect::<Vec<_>>(),
        }))
    }

    pub fn hit(&self, id: &str, i: usize) -> Option<Hit> {
        self.searches.lock().unwrap().get(&unhex(id)?)?.1.get(i).cloned()
    }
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
        let tx = g.connect_any(&Default::default(), vec![addr]).await.unwrap();
        let guid = random_guid();
        g.searches.lock().unwrap().insert(guid, ("hit".into(), vec![]));
        tx.send(g2::query("hit", guid).encode()).await.unwrap();
        for _ in 0..50 {
            if let Some(r) = g.results(&hex(&guid)) { if r["hits"].as_array().unwrap().len() == 1 {
                assert_eq!(r["hits"][0]["name"], "hit.mkv");
                assert_eq!(r["hits"][0]["downloadable"], true);
                assert!(g.hub().unwrap().contains("FakeHub"));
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
        let tx = g.connect_any(&Default::default(), vec![addr]).await.unwrap();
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

    #[test]
    fn guid_hex_round_trip_and_randomness() {
        let g = random_guid();
        assert_eq!(unhex(&hex(&g)), Some(g));
        assert_ne!(random_guid(), g);
        assert!(unhex("zz").is_none());
    }
}
