//! A G2 leaf that shares nothing: connects to a hub over any byte stream the caller provides
//! (direct inside the VPN, or through a proxy), searches, and reads hits. Field layouts follow
//! Shareaza's QueryHit.cpp; G2 numbers are little-endian unless a packet says otherwise.

use crate::Packet;
use std::net::{Ipv4Addr, SocketAddrV4};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

#[derive(Debug, Clone, PartialEq)]
pub struct Hit {
    pub name: String,
    pub size: Option<u64>,
    pub sha1: Option<[u8; 20]>,
    /// Where to fetch it: the node's address, unless it is firewalled (we can't accept pushes).
    pub addr: SocketAddrV4,
    pub firewalled: bool,
    /// An explicit download URL from /H/URL, if the node gave one.
    pub url: Option<String>,
    /// Gnutella file index, for /get/<index>/<name> when there is no SHA-1.
    pub index: Option<u32>,
}

impl Hit {
    /// HTTP address to fetch this hit from, or None when only a push could reach it.
    pub fn download_url(&self) -> Option<String> {
        if let Some(u) = &self.url { return Some(u.clone()); }
        if self.firewalled || self.addr.port() == 0 { return None; }
        match (self.sha1, self.index) {
            (Some(h), _) => Some(format!("http://{}/uri-res/N2R?urn:sha1:{}", self.addr, base32(&h))),
            (None, Some(i)) => Some(format!("http://{}/get/{i}/{}", self.addr, url_escape(&self.name))),
            _ => None,
        }
    }
}

/// A /QH2 packet as (search GUID, hits). None if it is malformed.
pub fn parse_qh2(p: &Packet) -> Option<([u8; 16], Vec<Hit>)> {
    if p.name != b"QH2" || p.payload.len() < 17 { return None; }
    let guid: [u8; 16] = p.payload[1..17].try_into().ok()?; // payload = hop count, then the search GUID
    let mut addr = SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0);
    let mut firewalled = false;
    for c in &p.children {
        match c.name.as_slice() {
            b"NA" if c.payload.len() == 6 => {
                let b = &c.payload;
                addr = SocketAddrV4::new(Ipv4Addr::new(b[0], b[1], b[2], b[3]), u16::from_le_bytes([b[4], b[5]]));
            }
            b"FW" => firewalled = true,
            b"SS" if !c.payload.is_empty() => firewalled |= c.payload[0] & 0x01 != 0,
            _ => {}
        }
    }
    firewalled |= is_private(*addr.ip());
    let hits = p.children.iter().filter(|c| c.name == b"H").filter_map(|h| {
        let mut hit = Hit { name: String::new(), size: None, sha1: None, addr, firewalled, url: None, index: None };
        for c in &h.children {
            let b = &c.payload;
            match c.name.as_slice() {
                b"SZ" if b.len() == 4 => hit.size = Some(u32::from_le_bytes(b[..4].try_into().ok()?) as u64),
                b"SZ" if b.len() == 8 => hit.size = Some(u64::from_le_bytes(b[..8].try_into().ok()?)),
                b"URN" => {
                    let nul = b.iter().position(|&x| x == 0)?;
                    let (kind, hash) = (&b[..nul], &b[nul + 1..]);
                    if (kind == b"sha1" || kind == b"bp" || kind == b"bitprint") && hash.len() >= 20 {
                        hit.sha1 = hash[..20].try_into().ok();
                    }
                }
                b"URL" if !b.is_empty() => hit.url = Some(String::from_utf8_lossy(b).into_owned()),
                _ => {}
            }
        }
        // DN last: without /SZ its first 4 bytes are the size
        let dn = &h.get("DN")?.payload;
        hit.name = if hit.size.is_none() && dn.len() > 4 {
            hit.size = Some(u32::from_le_bytes(dn[..4].try_into().ok()?) as u64);
            String::from_utf8_lossy(&dn[4..]).into_owned()
        } else {
            String::from_utf8_lossy(dn).into_owned()
        };
        Some(hit)
    }).collect();
    Some((guid, hits))
}

fn url_escape(s: &str) -> String {
    s.bytes().map(|b| if b.is_ascii_alphanumeric() || b"-._~".contains(&b) { (b as char).to_string() } else { format!("%{b:02X}") }).collect()
}

fn is_private(ip: Ipv4Addr) -> bool { ip.is_private() || ip.is_loopback() || ip.is_unspecified() || ip.is_link_local() }

/// RFC 4648 base32 without padding, as Gnutella URNs use.
pub fn base32(data: &[u8]) -> String {
    const A: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let (mut out, mut buf, mut bits) = (String::new(), 0u32, 0);
    for &b in data {
        buf = (buf << 8) | b as u32;
        bits += 8;
        while bits >= 5 { bits -= 5; out.push(A[((buf >> bits) & 31) as usize] as char); }
    }
    if bits > 0 { out.push(A[((buf << (5 - bits)) & 31) as usize] as char); }
    out
}

/// Connects as a leaf: the G2 handshake, then the packet stream. Returns bytes already read past the headers.
/// `g2` false makes it a plain Gnutella (G1) leaf handshake.
/// `tries` collects the hosts the other side suggests (X-Try-Hubs / X-Try-Ultrapeers), even when it refuses us.
pub async fn handshake<S: AsyncRead + AsyncWrite + Unpin>(s: &mut S, user_agent: &str, g2: bool, tries: &mut Vec<String>) -> Result<(Vec<u8>, String), String> {
    let accept = if g2 { "Accept: application/x-gnutella2\r\nX-Hub: False\r\n" } else { "" };
    let hello = format!("GNUTELLA CONNECT/0.6\r\nUser-Agent: {user_agent}\r\n{accept}X-Ultrapeer: False\r\n\r\n");
    s.write_all(hello.as_bytes()).await.map_err(|e| e.to_string())?;
    let mut buf = vec![];
    let end = loop {
        let mut b = [0u8; 2048];
        let n = s.read(&mut b).await.map_err(|e| e.to_string())?;
        if n == 0 { return Err("hub closed during handshake".into()); }
        buf.extend(&b[..n]);
        if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") { break i + 4; }
        if buf.len() > 16384 { return Err("handshake too long".into()); }
    };
    let head = String::from_utf8_lossy(&buf[..end]).to_string();
    tries.extend(try_hosts(&head));
    let first = head.lines().next().unwrap_or("");
    if !first.contains(" 200") { return Err(format!("hub refused: {first}")); }
    if head.to_lowercase().contains("application/x-gnutella2") != g2 { return Err("wrong network".into()); }
    let ok: &[u8] = if g2 { b"GNUTELLA/0.6 200 OK\r\nContent-Type: application/x-gnutella2\r\nX-Hub: False\r\n\r\n" } else { b"GNUTELLA/0.6 200 OK\r\n\r\n" };
    s.write_all(ok).await.map_err(|e| e.to_string())?;
    let agent = head.lines().find_map(|l| l.split_once(':').filter(|(k, _)| k.eq_ignore_ascii_case("user-agent")).map(|(_, v)| v.trim().to_string())).unwrap_or_default();
    Ok((buf.split_off(end), agent))
}

/// `X-Try-Hubs: 1.2.3.4:6346 2026-...,5.6.7.8:6346 ...` and `X-Try-Ultrapeers: 1.2.3.4:6346,...` from handshake headers.
pub fn try_hosts(head: &str) -> Vec<String> {
    head.lines().filter_map(|l| l.split_once(':')).filter(|(k, _)| { let k = k.trim().to_lowercase(); k == "x-try-hubs" || k == "x-try-ultrapeers" || k == "x-try" })
        .flat_map(|(_, v)| v.split(',')).filter_map(|e| e.split_whitespace().next()).filter(|a| a.parse::<std::net::SocketAddrV4>().is_ok())
        .map(str::to_string).collect()
}

/// Hosts from a cache's answer: GWC v2 `H|ip:port|...` lines, or v1 bare `ip:port` lines.
pub fn parse_gwc(body: &str) -> Vec<String> {
    body.lines().map(str::trim).filter_map(|l| match l.strip_prefix("h|").or_else(|| l.strip_prefix("H|")) {
        Some(v2) => v2.split('|').next(),
        None => l.parse::<std::net::SocketAddrV4>().is_ok().then_some(l),
    }).map(str::to_string).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn qh2(children: Vec<Packet>) -> Packet {
        let mut p = Packet::new("QH2");
        p.children = children;
        p.payload = [vec![0u8], vec![9u8; 16]].concat();
        p
    }

    #[test]
    fn parses_a_hit_like_shareaza_sends() {
        let sha = [0xAB; 20];
        let urn = [b"sha1\0".to_vec(), sha.to_vec()].concat();
        let p = qh2(vec![
            Packet::new("GU").with_payload(vec![1; 16]),
            Packet::new("NA").with_payload(vec![83, 164, 199, 135, 0x2D, 0xB4]),
            Packet::new("H").child(Packet::new("URN").with_payload(urn)).child(Packet::new("SZ").with_payload(5000u32.to_le_bytes().to_vec()))
                .child(Packet::new("DN").with_payload(b"Mastering Ubuntu.pdf".to_vec())),
        ]);
        let bytes = p.encode();
        let (decoded, _) = Packet::decode(&bytes).unwrap().unwrap();
        let (guid, hits) = parse_qh2(&decoded).unwrap();
        assert_eq!(guid, [9; 16]);
        let h = &hits[0];
        assert_eq!((h.name.as_str(), h.size, h.firewalled), ("Mastering Ubuntu.pdf", Some(5000), false));
        assert_eq!(h.addr.to_string(), "83.164.199.135:46125");
        assert_eq!(h.download_url().unwrap(), format!("http://83.164.199.135:46125/uri-res/N2R?urn:sha1:{}", base32(&sha)));
    }

    #[test]
    fn firewalled_or_private_hits_have_no_url() {
        let h = |na: Vec<u8>, extra: Vec<Packet>| {
            let mut c = vec![Packet::new("NA").with_payload(na), Packet::new("H").child(Packet::new("URN").with_payload([b"sha1\0".to_vec(), vec![1; 20]].concat())).child(Packet::new("DN").with_payload(vec![0, 0, 0, 0, b'a']))];
            c.extend(extra);
            parse_qh2(&qh2(c)).unwrap().1.remove(0)
        };
        assert!(h(vec![192, 168, 1, 5, 1, 2], vec![]).download_url().is_none());
        assert!(h(vec![8, 8, 8, 8, 1, 2], vec![Packet::new("FW")]).download_url().is_none());
        assert!(h(vec![8, 8, 8, 8, 1, 2], vec![]).download_url().is_some());
    }

    #[test]
    fn base32_matches_rfc4648() {
        assert_eq!(base32(b"foobar"), "MZXW6YTBOI");
        assert_eq!(base32(&[0; 20]).len(), 32);
    }

    #[test]
    fn gwc_lines() {
        assert_eq!(parse_gwc("h|1.2.3.4:6346|100\ni|pong|x\nH|5.6.7.8:1\n"), vec!["1.2.3.4:6346", "5.6.7.8:1"]);
    }

    #[test]
    fn gwc_v1_and_v2() {
        assert_eq!(parse_gwc("H|1.2.3.4:6346|100\n5.6.7.8:6347\nU|http://x/\nERROR\n"), ["1.2.3.4:6346", "5.6.7.8:6347"]);
    }

    #[test]
    fn try_headers() {
        let h = "GNUTELLA/0.6 503 Full\r\nX-Try-Ultrapeers: 1.2.3.4:6346,5.6.7.8:6347\r\nX-Try-Hubs: 9.9.9.9:6346 2026-12-08T10:00Z,bad\r\n\r\n";
        assert_eq!(try_hosts(h), ["1.2.3.4:6346", "5.6.7.8:6347", "9.9.9.9:6346"]);
    }
}
