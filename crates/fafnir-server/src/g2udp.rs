//! G2 search over UDP, the way Shareaza's leaf searches (ManagedSearch.cpp): ask each hub for a query key
//! (QKR), send it the query (Q2 with /UDP and the key), and walk on to the hubs its acknowledgement (QA /S) names.
//! A hub's TCP link only reaches that hub's own cluster; this reaches hundreds of hubs.
//! The return address in /UDP is 0.0.0.0:0, so each hub answers the address it sees (our VPN exit), as Shareaza allows.
//! We send nothing but key requests, queries and datagram acks: no answers to queries, no uploads.

use g2::{Packet, client::{Hit, parse_qh2}};
use std::{collections::{HashMap, HashSet, VecDeque}, io::Read, net::SocketAddrV4, sync::{Arc, Mutex, atomic::{AtomicU16, Ordering}}, time::Duration};
use tokio::net::UdpSocket;

/// How long and how wide one search walks. Shareaza keeps walking for minutes; two is plenty for a result list.
const WALK_TIME: Duration = Duration::from_secs(120);
const WALK_HUBS: usize = 300;
/// Hubs contacted per second.
const RATE: u64 = 10;

type Searches = Arc<Mutex<HashMap<[u8; 16], (String, Vec<Hit>)>>>;

#[derive(Default)]
struct Walk { queue: VecDeque<SocketAddrV4>, seen: HashSet<SocketAddrV4>, hubs: usize }

pub struct Udp {
    sock: Arc<UdpSocket>,
    keys: Arc<Mutex<HashMap<SocketAddrV4, [u8; 4]>>>,
    walks: Arc<Mutex<HashMap<[u8; 16], Walk>>>,
    /// Hubs heard from over UDP (key answers, QA lists), newest first: the next walk starts with these,
    /// since most saved hosts are long gone.
    live: Arc<Mutex<VecDeque<SocketAddrV4>>>,
    seq: AtomicU16,
}

impl Udp {
    /// Binds the G2 UDP port (FAFNIR_G2_UDP_PORT, default 6346; 0 = any) and starts the reader.
    pub async fn start(searches: Searches) -> std::io::Result<Arc<Udp>> {
        let port: u16 = std::env::var("FAFNIR_G2_UDP_PORT").ok().and_then(|p| p.parse().ok()).unwrap_or(6346);
        let sock = match UdpSocket::bind(("0.0.0.0", port)).await { Ok(s) => s, Err(_) => UdpSocket::bind("0.0.0.0:0").await? };
        let u = Arc::new(Udp { sock: Arc::new(sock), keys: Default::default(), walks: Default::default(), live: Default::default(), seq: AtomicU16::new(1) });
        let (sock, keys, walks, live) = (u.sock.clone(), u.keys.clone(), u.walks.clone(), u.live.clone());
        tokio::spawn(async move {
            let mut parts: HashMap<(std::net::SocketAddr, u16), (u8, HashMap<u8, Vec<u8>>)> = HashMap::new();
            let mut b = vec![0u8; 65536];
            loop {
                let Ok((n, from)) = sock.recv_from(&mut b).await else { continue };
                let d = &b[..n];
                let Some(f) = Frame::parse(d) else { continue };
                if f.flags & 2 != 0 { let _ = sock.send_to(&f.ack(), from).await; }
                if f.count == 0 { continue; } // an ack
                let body = if f.count == 1 { f.data.to_vec() } else {
                    if parts.len() > 512 { parts.clear(); } // shortcut: drop half-built datagrams wholesale, fine at search volumes
                    let e = parts.entry((from, f.seq)).or_insert((f.count, HashMap::new()));
                    e.1.insert(f.part, f.data.to_vec());
                    if e.1.len() < e.0 as usize { continue; }
                    let (_, mut got) = parts.remove(&(from, f.seq)).unwrap();
                    let mut v = vec![];
                    for i in 1..=f.count { match got.remove(&i) { Some(p) => v.extend(p), None => break } }
                    v
                };
                let body = if f.flags & 1 != 0 {
                    let mut out = vec![];
                    if flate2::read::ZlibDecoder::new(&body[..]).take(1 << 20).read_to_end(&mut out).is_err() { continue; }
                    out
                } else { body };
                let Ok(Some((p, _))) = Packet::decode(&body) else { continue };
                let std::net::SocketAddr::V4(from) = from else { continue };
                handle(&p, from, &keys, &walks, &searches, &live);
            }
        });
        Ok(u)
    }

    fn send(&self, to: SocketAddrV4, p: &Packet) {
        let seq = self.seq.fetch_add(1, Ordering::Relaxed);
        let d = Frame { flags: 0, seq, part: 1, count: 1, data: &p.encode() }.bytes();
        let sock = self.sock.clone();
        tokio::spawn(async move { let _ = sock.send_to(&d, to).await; });
    }

    /// Walks the network for one search. `start` are hubs to begin with (the host cache, connected hubs first).
    pub async fn walk(self: Arc<Self>, guid: [u8; 16], words: String, start: Vec<SocketAddrV4>) {
        {
            let mut w = self.walks.lock().unwrap();
            let e = w.entry(guid).or_default();
            let live: Vec<SocketAddrV4> = self.live.lock().unwrap().iter().copied().collect();
            for h in live.into_iter().chain(start) { if e.seen.insert(h) { e.queue.push_back(h); } }
        }
        let end = tokio::time::Instant::now() + WALK_TIME;
        let mut waiting: Vec<(SocketAddrV4, tokio::time::Instant)> = vec![]; // asked for a key, not yet queried
        let mut tick = tokio::time::interval(Duration::from_millis(1000 / RATE));
        while tokio::time::Instant::now() < end {
            tick.tick().await;
            let now = tokio::time::Instant::now();
            // query every hub whose key has arrived; forget ones that never answered
            waiting.retain(|(h, asked)| match self.keys.lock().unwrap().get(h).copied() {
                Some(k) => { self.send(*h, &query(&words, guid, k)); false }
                None => now.duration_since(*asked) < Duration::from_secs(10),
            });
            let next = {
                let mut w = self.walks.lock().unwrap();
                let Some(e) = w.get_mut(&guid) else { break };
                if e.hubs >= WALK_HUBS { None } else { let h = e.queue.pop_front(); if h.is_some() { e.hubs += 1; } h }
            };
            let Some(h) = next else { if waiting.is_empty() && self.walks.lock().unwrap().get(&guid).is_none_or(|e| e.queue.is_empty()) { tokio::time::sleep(Duration::from_secs(2)).await; } continue };
            match self.keys.lock().unwrap().get(&h).copied() {
                Some(k) => self.send(h, &query(&words, guid, k)),
                None => { self.send(h, &Packet::new("QKR")); waiting.push((h, now)); }
            }
        }
        self.walks.lock().unwrap().remove(&guid);
    }

    /// Hubs this search has contacted so far.
    pub fn walked(&self, guid: &[u8; 16]) -> Option<usize> { self.walks.lock().unwrap().get(guid).map(|w| w.hubs) }
}

/// Q2 with /UDP 0.0.0.0:0 + query key: "answer the address you see".
fn query(words: &str, guid: [u8; 16], key: [u8; 4]) -> Packet {
    let mut q = g2::query(words, guid);
    q.children.insert(0, Packet::new("UDP").with_payload([[0u8; 6].as_slice(), &key].concat()));
    q
}

fn addr(b: &[u8]) -> Option<SocketAddrV4> {
    (b.len() >= 6).then(|| SocketAddrV4::new([b[0], b[1], b[2], b[3]].into(), u16::from_le_bytes([b[4], b[5]])))
}

fn handle(p: &Packet, from: SocketAddrV4, keys: &Mutex<HashMap<SocketAddrV4, [u8; 4]>>, walks: &Mutex<HashMap<[u8; 16], Walk>>, searches: &Searches, live: &Mutex<VecDeque<SocketAddrV4>>) {
    let heard = |h: SocketAddrV4| { let mut l = live.lock().unwrap(); l.retain(|x| *x != h); l.push_front(h); l.truncate(2000); };
    match p.name.as_slice() {
        b"QKA" => if let Some(k) = p.get("QK").filter(|k| k.payload.len() >= 4) {
            let mut keys = keys.lock().unwrap();
            if keys.len() > 4096 { keys.clear(); }
            keys.insert(from, k.payload[..4].try_into().unwrap());
            drop(keys);
            heard(from);
        },
        // QA: /D hubs already searched, /S hubs to try next; payload is the search GUID
        b"QA" => if let Ok(guid) = <[u8; 16]>::try_from(p.payload.get(p.payload.len().saturating_sub(16)..).unwrap_or(&[])) {
            if let Some(w) = walks.lock().unwrap().get_mut(&guid) {
                for c in &p.children {
                    let Some(h) = addr(&c.payload) else { continue };
                    match c.name.as_slice() {
                        b"D" => { w.seen.insert(h); heard(h); }
                        b"S" => { if w.seen.insert(h) { w.queue.push_back(h); } heard(h); }
                        _ => {}
                    }
                }
            }
        },
        b"QH2" => if let Some((guid, hits)) = parse_qh2(p) {
            if let Some(s) = searches.lock().unwrap().get_mut(&guid) { s.1.extend(hits); }
        },
        _ => {}
    }
}

/// The G2 datagram header (Datagrams.h SGP_HEADER): "GND", flags (1 deflate, 2 ack me), sequence (LE), part, count.
struct Frame<'a> { flags: u8, seq: u16, part: u8, count: u8, data: &'a [u8] }

impl<'a> Frame<'a> {
    fn parse(d: &'a [u8]) -> Option<Self> {
        (d.len() >= 8 && (&d[..3] == b"GND" || &d[..3] == b"SGP"))
            .then(|| Frame { flags: d[3], seq: u16::from_le_bytes([d[4], d[5]]), part: d[6], count: d[7], data: &d[8..] })
    }
    fn bytes(&self) -> Vec<u8> { [b"GND".as_slice(), &[self.flags], &self.seq.to_le_bytes(), &[self.part, self.count], self.data].concat() }
    /// An ack is the same header with flags 0 and count 0.
    fn ack(&self) -> Vec<u8> { Frame { flags: 0, seq: self.seq, part: self.part, count: 0, data: &[] }.bytes() }
}

#[cfg(test)]
mod tests {
    use super::*;

    // A fake hub on UDP: answers QKR with a key, and a keyed Q2 with QA (naming a second hub) and a deflated, two-part QH2.
    async fn fake_hub(next: Option<SocketAddrV4>) -> SocketAddrV4 {
        let s = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let me = match s.local_addr().unwrap() { std::net::SocketAddr::V4(a) => a, _ => unreachable!() };
        tokio::spawn(async move {
            let mut b = vec![0u8; 65536];
            loop {
                let (n, from) = s.recv_from(&mut b).await.unwrap();
                let f = Frame::parse(&b[..n]).unwrap();
                if f.count == 0 { continue; }
                let (p, _) = Packet::decode(f.data).unwrap().unwrap();
                let reply = |p: Packet, flags: u8| Frame { flags, seq: 9, part: 1, count: 1, data: &p.encode() }.bytes();
                match p.name.as_slice() {
                    b"QKR" => { s.send_to(&reply(Packet::new("QKA").child(Packet::new("QK").with_payload(vec![1, 2, 3, 4])), 2), from).await.unwrap(); }
                    b"Q2" => {
                        let udp = &p.get("UDP").unwrap().payload;
                        assert_eq!(udp, &[0, 0, 0, 0, 0, 0, 1, 2, 3, 4]);
                        let guid = p.payload.clone();
                        let mut qa = Packet::new("QA").child(Packet::new("D").with_payload([127, 0, 0, 1, (me.port() & 255) as u8, (me.port() >> 8) as u8, 0, 0]));
                        if let Some(h) = next { qa = qa.child(Packet::new("S").with_payload([h.ip().octets().as_slice(), &h.port().to_le_bytes(), &[0; 4]].concat())); }
                        qa.payload = guid.clone();
                        s.send_to(&reply(qa, 0), from).await.unwrap();
                        let mut qh2 = Packet::new("QH2").child(Packet::new("NA").with_payload(vec![8, 8, 8, 8, 0xE1, 0x1A]))
                            .child(Packet::new("H").child(Packet::new("URN").with_payload([b"sha1\0".to_vec(), vec![me.port() as u8; 20]].concat()))
                                .child(Packet::new("SZ").with_payload(7u32.to_le_bytes().to_vec())).child(Packet::new("DN").with_payload(format!("from {}", me.port()).into_bytes())));
                        qh2.payload = [vec![0], guid].concat();
                        let mut z = flate2::write::ZlibEncoder::new(vec![], flate2::Compression::default());
                        std::io::Write::write_all(&mut z, &qh2.encode()).unwrap();
                        let z = z.finish().unwrap();
                        let (a, c) = z.split_at(z.len() / 2);
                        s.send_to(&Frame { flags: 1, seq: 5, part: 2, count: 2, data: c }.bytes(), from).await.unwrap(); // out of order
                        s.send_to(&Frame { flags: 1, seq: 5, part: 1, count: 2, data: a }.bytes(), from).await.unwrap();
                    }
                    _ => {}
                }
            }
        });
        me
    }

    #[tokio::test]
    async fn walks_from_hub_to_hub_and_collects_hits() {
        unsafe { std::env::set_var("FAFNIR_G2_UDP_PORT", "0") };
        let second = fake_hub(None).await;
        let first = fake_hub(Some(second)).await;
        let searches: Searches = Default::default();
        let guid = [5u8; 16];
        searches.lock().unwrap().insert(guid, ("x".into(), vec![]));
        let u = Udp::start(searches.clone()).await.unwrap();
        tokio::spawn(u.clone().walk(guid, "x".into(), vec![first]));
        for _ in 0..60 {
            let names: Vec<String> = searches.lock().unwrap()[&guid].1.iter().map(|h| h.name.clone()).collect();
            if names.len() == 2 {
                assert!(names.contains(&format!("from {}", first.port())) && names.contains(&format!("from {}", second.port())));
                assert_eq!(u.walked(&guid), Some(2));
                return;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        panic!("hits: {:?}", searches.lock().unwrap()[&guid].1);
    }

    #[test]
    fn frame_round_trip_and_ack() {
        let f = Frame { flags: 2, seq: 0x1234, part: 1, count: 1, data: b"x" };
        let b = f.bytes();
        assert_eq!(b, b"GND\x02\x34\x12\x01\x01x");
        assert_eq!(Frame::parse(&b).unwrap().ack(), b"GND\x00\x34\x12\x01\x00");
    }
}
