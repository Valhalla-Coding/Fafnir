//! Gnutella 0.6 (G1) messages for a leaf that shares nothing, after Shareaza's G1Packet/QueryHit.cpp.
//! Header: 16-byte GUID, type, TTL, hops, payload length (4 bytes LE).

use crate::client::Hit;
use std::net::{Ipv4Addr, SocketAddrV4};

pub const PING: u8 = 0x00;
pub const PONG: u8 = 0x01;
pub const QUERY: u8 = 0x80;
pub const HIT: u8 = 0x81;

#[derive(Debug, Clone, PartialEq)]
pub struct Msg { pub guid: [u8; 16], pub kind: u8, pub ttl: u8, pub hops: u8, pub payload: Vec<u8> }

impl Msg {
    pub fn encode(&self) -> Vec<u8> {
        let mut v = self.guid.to_vec();
        v.extend([self.kind, self.ttl, self.hops]);
        v.extend((self.payload.len() as u32).to_le_bytes());
        v.extend(&self.payload);
        v
    }

    /// One message from the front of `buf`; Ok(None) = need more bytes.
    pub fn decode(buf: &[u8]) -> Result<Option<(Msg, usize)>, String> {
        if buf.len() < 23 { return Ok(None); }
        let len = u32::from_le_bytes(buf[19..23].try_into().unwrap()) as usize;
        if len > 64 * 1024 { return Err("oversized message".into()); }
        if buf.len() < 23 + len { return Ok(None); }
        Ok(Some((Msg { guid: buf[..16].try_into().unwrap(), kind: buf[16], ttl: buf[17], hops: buf[18], payload: buf[23..23 + len].to_vec() }, 23 + len)))
    }
}

/// A search; firewalled nodes skip answering, since neither side could connect.
/// "urn:" after the text asks for SHA-1s in the hits.
pub fn query(text: &str, guid: [u8; 16]) -> Msg {
    let mut p = vec![0x80 | 0x40 | 0x08, 0]; // flags present | firewalled | GGEP "H" understood (Shareaza G1_QF_*)
    p.extend(text.as_bytes());
    p.push(0);
    p.extend(b"urn:");
    p.push(0);
    Msg { guid, kind: QUERY, ttl: 4, hops: 0, payload: p }
}

/// Our answer to a ping: port and address 0, since we accept nothing, then the library size we show
/// (file count, KB), as Shareaza's G1Packet.cpp OnPing writes them.
pub fn pong(ping: &Msg, files: u32, kb: u32) -> Msg {
    let mut p = vec![0; 6];
    p.extend(files.to_le_bytes());
    p.extend(kb.to_le_bytes());
    Msg { guid: ping.guid, kind: PONG, ttl: ping.hops.max(1), hops: 0, payload: p }
}

/// Hits from a query hit (0x81). The trailer (vendor, flags, servent GUID) is read from the end.
pub fn parse_hits(m: &Msg) -> Vec<Hit> {
    let p = &m.payload;
    if m.kind != HIT || p.len() < 11 + 16 { return vec![]; }
    let count = p[0] as usize;
    let port = u16::from_le_bytes([p[1], p[2]]);
    let ip = Ipv4Addr::new(p[3], p[4], p[5], p[6]);
    let addr = SocketAddrV4::new(ip, port);
    let body = &p[11..p.len() - 16];
    let mut hits = vec![];
    let mut i = 0;
    for _ in 0..count {
        if i + 8 > body.len() { break; }
        let index = u32::from_le_bytes(body[i..i + 4].try_into().unwrap());
        let size = u32::from_le_bytes(body[i + 4..i + 8].try_into().unwrap()) as u64;
        i += 8;
        let Some(n) = body[i..].iter().position(|&b| b == 0) else { break };
        let name = String::from_utf8_lossy(&body[i..i + n]).into_owned();
        i += n + 1;
        let Some(e) = body[i..].iter().position(|&b| b == 0) else { break };
        let sha1 = extensions_sha1(&body[i..i + e]);
        i += e + 1;
        hits.push(Hit { name, size: Some(size), sha1, addr, firewalled: false, url: None, index: Some(index), peer: Default::default(), found: super::client::now() });
    }
    // Trailer after the hits: vendor code (4), open-data size (1), then two flag bytes.
    let push = body.get(i + 4).is_some_and(|&n| n >= 2) && body.get(i + 5..i + 7).is_some_and(|f| (f[0] | f[1]) & 0x01 != 0);
    let fw = push || port == 0 || ip.is_private() || ip.is_loopback() || ip.is_unspecified();
    // flag byte 1 says which bits of byte 2 are set: 0x04 busy, 0x08 stable (as Shareaza reads them)
    let f = body.get(i + 5..i + 7).filter(|_| body.get(i + 4).is_some_and(|&n| n >= 2));
    let peer = crate::client::Peer {
        vendor: body.get(i..i + 4).map(|v| String::from_utf8_lossy(v).into_owned()),
        busy: f.is_some_and(|f| f[0] & f[1] & 0x04 != 0),
        stable: f.is_some_and(|f| f[0] & f[1] & 0x08 != 0),
        speed: u32::from_le_bytes([p[7], p[8], p[9], p[10]]),
        ..Default::default()
    };
    for h in &mut hits { h.firewalled = fw; h.peer = peer.clone(); }
    hits
}

/// SHA-1 from a hit's extension area: HUGE text ("urn:sha1:BASE32", parts split by 0x1C) or GGEP "H".
fn extensions_sha1(ext: &[u8]) -> Option<[u8; 20]> {
    for part in ext.split(|&b| b == 0x1C) {
        if let Some(rest) = part.strip_prefix(b"urn:sha1:") { if let Some(h) = unbase32(&rest[..rest.len().min(32)]) { return Some(h); } }
        if part.first() == Some(&0xC3) { if let Some(h) = ggep_h(&part[1..]) { return Some(h); } }
    }
    None
}

// GGEP: per extension a flags byte (0x80 last, 0x40 COBS, 0x20 deflated, low 4 bits = id length), the id,
// then a length in 1-3 bytes of 6 bits each (0x40 marks the last length byte), then the data.
fn ggep_h(mut b: &[u8]) -> Option<[u8; 20]> {
    loop {
        let flags = *b.first()?;
        let id_len = (flags & 0x0F) as usize;
        let id = b.get(1..1 + id_len)?;
        let mut j = 1 + id_len;
        let mut len = 0usize;
        for _ in 0..3 {
            let x = *b.get(j)?;
            j += 1;
            len = (len << 6) | (x & 0x3F) as usize;
            if x & 0x40 != 0 { break; }
        }
        let data = b.get(j..j + len)?;
        if id == b"H" && flags & 0x60 == 0 && data.first() == Some(&1) && data.len() >= 21 { return data[1..21].try_into().ok(); }
        if flags & 0x80 != 0 { return None; }
        b = &b[j + len..];
    }
}

fn unbase32(s: &[u8]) -> Option<[u8; 20]> {
    if s.len() != 32 { return None; }
    let (mut out, mut buf, mut bits) = (Vec::with_capacity(20), 0u64, 0);
    for &c in s {
        let v = match c.to_ascii_uppercase() { b'A'..=b'Z' => c.to_ascii_uppercase() - b'A', b'2'..=b'7' => c - b'2' + 26, _ => return None };
        buf = (buf << 5) | v as u64;
        bits += 5;
        if bits >= 8 { bits -= 8; out.push((buf >> bits) as u8); }
    }
    out.try_into().ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::client::base32;

    fn hit_msg(ip: [u8; 4], flags: [u8; 2], ext: Vec<u8>) -> Msg {
        let mut p = vec![1u8];
        p.extend(6346u16.to_le_bytes());
        p.extend(ip);
        p.extend(100u32.to_le_bytes());
        p.extend(7u32.to_le_bytes());
        p.extend(1234u32.to_le_bytes());
        p.extend(b"song.mp3\0");
        p.extend(ext);
        p.push(0);
        p.extend(b"GTKG");
        p.push(2);
        p.extend(flags);
        p.extend([9u8; 16]);
        Msg { guid: [1; 16], kind: HIT, ttl: 1, hops: 2, payload: p }
    }

    #[test]
    fn round_trip_and_partial() {
        let q = query("ubuntu", [5; 16]);
        let b = q.encode();
        assert_eq!(Msg::decode(&b).unwrap().unwrap(), (q, b.len()));
        assert!(Msg::decode(&b[..b.len() - 1]).unwrap().is_none());
    }

    #[test]
    fn hit_with_huge_urn() {
        let sha = [0x42; 20];
        let ext = format!("urn:sha1:{}", base32(&sha)).into_bytes();
        let h = &parse_hits(&hit_msg([8, 8, 8, 8], [0, 0], ext))[0];
        assert_eq!((h.name.as_str(), h.size, h.sha1, h.index, h.firewalled), ("song.mp3", Some(1234), Some(sha), Some(7), false));
        assert_eq!(h.addr.to_string(), "8.8.8.8:6346");
    }

    #[test]
    fn hit_with_ggep_h_and_push_flag() {
        let sha = [0x11; 20];
        let mut ext = vec![0xC3, 0x80 | 1, b'H', 0x40 | 21, 1];
        ext.extend(sha);
        let h = &parse_hits(&hit_msg([8, 8, 8, 8], [0x01, 0x01], ext))[0];
        assert_eq!(h.sha1, Some(sha));
        assert!(h.firewalled);
    }
}
