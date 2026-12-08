//! Gnutella2 packets, after Shareaza's G2Packet.cpp (GPL-2.0-or-later).
//!
//! A packet is: control byte, length (0-3 bytes, little-endian), name (1-8 bytes), then children (if the
//! compound flag is set, ended by a 0x00 byte when a payload follows) and the payload.
//! Control byte: bits 7-6 = length-of-length, bits 5-3 = name length - 1, bit 2 = compound, bit 1 = big-endian.

pub mod client;
pub mod g1;

/// G2 caches from Shareaza's Data/DefaultServices.dat ("2" and "M" lines); the first answered in Dec 2026.
pub const CACHES: &[&str] = &[
    "http://dkac.trillinux.org/dkac/dkac.php",
    "http://au.gnutella.dyslexicfish.net:3559/", "http://uk.gnutella.dyslexicfish.net:3559/",
    "http://useast.gnutella.dyslexicfish.net:3559/", "http://uswest.gnutella.dyslexicfish.net:3559/",
    "http://cache.ce3c.be/", "http://cache.ibel.de/", "http://ping.pongwar.com/",
    "http://gwc.centrump2p.com/skulls.php", "http://disobscure.velum-ultra.com/skulls.php",
];

/// Gnutella (G1) caches from the same file ("1" and "M" lines): dyslexicfish serves G1 on 3558, G2 on 3559.
pub const G1_CACHES: &[&str] = &[
    "http://uk.gnutella.dyslexicfish.net:3558/", "http://useast.gnutella.dyslexicfish.net:3558/",
    "http://uswest.gnutella.dyslexicfish.net:3558/", "http://au.gnutella.dyslexicfish.net:3558/",
    "http://gwc.centrump2p.com/skulls.php", "http://disobscure.velum-ultra.com/skulls.php",
    "http://gwctest.zapto.org:1337/", "http://tenafly5k.com/gwc/skulls.php",
];

#[derive(Debug, Clone, PartialEq, Default)]
pub struct Packet {
    pub name: Vec<u8>,
    pub children: Vec<Packet>,
    pub payload: Vec<u8>,
}

impl Packet {
    pub fn new(name: &str) -> Packet { Packet { name: name.as_bytes().to_vec(), ..Default::default() } }
    pub fn with_payload(mut self, p: impl Into<Vec<u8>>) -> Packet { self.payload = p.into(); self }
    pub fn child(mut self, c: Packet) -> Packet { self.children.push(c); self }
    pub fn name(&self) -> String { String::from_utf8_lossy(&self.name).into_owned() }
    pub fn get(&self, name: &str) -> Option<&Packet> { self.children.iter().find(|c| c.name == name.as_bytes()) }

    pub fn encode(&self) -> Vec<u8> {
        assert!((1..=8).contains(&self.name.len()), "G2 names are 1-8 bytes");
        let mut body = vec![];
        for c in &self.children { body.extend(c.encode()); }
        if !self.children.is_empty() && !self.payload.is_empty() { body.push(0); }
        body.extend(&self.payload);
        let len = body.len();
        let len_len = if len == 0 { 0 } else if len < 0x100 { 1 } else if len < 0x10000 { 2 } else { 3 };
        let compound = if self.children.is_empty() { 0 } else { 0x04 };
        let mut out = vec![(len_len << 6) as u8 | (((self.name.len() - 1) as u8) << 3) | compound];
        out.extend(&(len as u32).to_le_bytes()[..len_len]);
        out.extend(&self.name);
        out.extend(body);
        out
    }

    /// Parses one packet from the front of `buf`. Ok(None) = need more bytes. Returns the bytes used.
    pub fn decode(buf: &[u8]) -> Result<Option<(Packet, usize)>, String> {
        let Some(&cb) = buf.first() else { return Ok(None) };
        if cb == 0 { return Err("zero control byte where a packet was expected".into()); }
        let (len_len, name_len, compound, big) = ((cb >> 6) as usize, ((cb >> 3) & 7) as usize + 1, cb & 0x04 != 0, cb & 0x02 != 0);
        let head = 1 + len_len + name_len;
        if buf.len() < head { return Ok(None); }
        let mut lb = [0u8; 4];
        lb[..len_len].copy_from_slice(&buf[1..1 + len_len]);
        if big { lb[..len_len].reverse(); }
        let len = u32::from_le_bytes(lb) as usize;
        if buf.len() < head + len { return Ok(None); }
        let mut p = Packet { name: buf[1 + len_len..head].to_vec(), ..Default::default() };
        let mut body = &buf[head..head + len];
        if compound {
            while let Some(&b) = body.first() {
                if b == 0 { body = &body[1..]; break; }
                let (c, used) = Packet::decode(body)?.ok_or("child packet runs past its parent")?;
                p.children.push(c);
                body = &body[used..];
            }
        }
        p.payload = body.to_vec();
        Ok(Some((p, head + len)))
    }
}

/// A query: search text in /Q2/DN, a random 16-byte GUID as payload. Without a /UDP child,
/// hubs send the hits back over this TCP connection.
pub fn query(text: &str, guid: [u8; 16]) -> Packet {
    Packet::new("Q2").child(Packet::new("DN").with_payload(text.as_bytes())).with_payload(guid)
}

/// File names from a /QH2 hit packet (its /H children). When /H has no /SZ, /H/DN starts with a 4-byte size.
pub fn hit_names(qh2: &Packet) -> Vec<String> {
    qh2.children.iter().filter(|c| c.name == b"H").filter_map(|h| {
        let dn = &h.get("DN")?.payload;
        let dn = if h.get("SZ").is_none() && dn.len() > 4 { &dn[4..] } else { &dn[..] };
        Some(String::from_utf8_lossy(dn).into_owned())
    }).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_compound_with_payload() {
        let q = query("debian iso", [7; 16]);
        let bytes = q.encode();
        let (back, used) = Packet::decode(&bytes).unwrap().unwrap();
        assert_eq!(used, bytes.len());
        assert_eq!(back, q);
        assert_eq!(back.get("DN").unwrap().payload, b"debian iso");
    }

    #[test]
    fn known_bytes() {
        // /PI with no payload: control 0b00_000_000 (len_len 0, name_len 2 -> 1), name "PI"
        assert_eq!(Packet::new("PI").encode(), vec![0x08, b'P', b'I']);
        assert_eq!(Packet::decode(&[0x08, b'P', b'I', 0x99]).unwrap().unwrap(), (Packet::new("PI"), 3));
    }

    #[test]
    fn waits_for_more_bytes_and_rejects_garbage() {
        let bytes = query("x", [1; 16]).encode();
        assert!(Packet::decode(&bytes[..bytes.len() - 1]).unwrap().is_none());
        assert!(Packet::decode(&[0x00]).is_err());
    }

    #[test]
    fn hit_names_strip_inline_size() {
        let mut dn = 1234u32.to_le_bytes().to_vec();
        dn.extend(b"film.mkv");
        let qh2 = Packet::new("QH2")
            .child(Packet::new("H").child(Packet::new("DN").with_payload(dn)))
            .child(Packet::new("H").child(Packet::new("SZ").with_payload(vec![1, 0, 0, 0])).child(Packet::new("DN").with_payload(b"a.txt".to_vec())));
        assert_eq!(hit_names(&qh2), vec!["film.mkv", "a.txt"]);
    }
}

