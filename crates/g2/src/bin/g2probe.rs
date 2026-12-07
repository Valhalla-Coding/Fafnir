//! Live check of the Gnutella2 network: finds hubs through GWebCaches, connects as a leaf
//! (sharing nothing), sends one search and prints what comes back.
//! Run: cargo run --release -p g2 --bin g2probe -- "search words"

use g2::{Packet, hit_names, query};
use std::time::{Duration, Instant};
use tokio::{io::{AsyncReadExt, AsyncWriteExt}, net::TcpStream, time::timeout};

// G2 caches from Shareaza's Data/DefaultServices.dat ("2" and "M" lines).
const CACHES: &[&str] = &[
    "http://au.gnutella.dyslexicfish.net:3559/", "http://uk.gnutella.dyslexicfish.net:3559/",
    "http://useast.gnutella.dyslexicfish.net:3559/", "http://uswest.gnutella.dyslexicfish.net:3559/",
    "http://cache.ce3c.be/", "http://cache.ibel.de/", "http://dkac.trillinux.org/dkac/dkac.php",
    "http://ping.pongwar.com/", "http://www.k33bz.com/g2/bazooka.php",
    "http://gwc.centrump2p.com/skulls.php", "http://disobscure.velum-ultra.com/skulls.php",
];

#[tokio::main]
async fn main() {
    let search = std::env::args().nth(1).unwrap_or_else(|| "ubuntu".into());
    let http = reqwest::Client::builder().timeout(Duration::from_secs(10)).build().unwrap();
    let mut hubs = vec![];
    for c in CACHES {
        let url = format!("{c}?get=1&net=gnutella2&client=FAFN&version=0.1");
        match http.get(&url).send().await.and_then(|r| r.error_for_status()) {
            Ok(r) => {
                let body = r.text().await.unwrap_or_default();
                let found: Vec<String> = body.lines().filter_map(|l| l.strip_prefix("h|").or_else(|| l.strip_prefix("H|")))
                    .filter_map(|l| l.split('|').next()).map(str::to_string).collect();
                println!("cache {c}: {} hubs", found.len());
                hubs.extend(found);
            }
            Err(e) => println!("cache {c}: failed ({e})"),
        }
    }
    hubs.sort();
    hubs.dedup();
    println!("\n{} hubs in total. Trying them one at a time...", hubs.len());
    for hub in hubs.iter().take(30) {
        match timeout(Duration::from_secs(45), probe(hub, &search)).await {
            Ok(Ok(())) => return,
            Ok(Err(e)) => println!("{hub}: {e}"),
            Err(_) => println!("{hub}: gave up after 45 s"),
        }
    }
    println!("\nNo hub accepted us and answered a search.");
}

async fn probe(hub: &str, search: &str) -> Result<(), String> {
    let mut s = timeout(Duration::from_secs(5), TcpStream::connect(hub)).await.map_err(|_| "connect timed out")?.map_err(|e| e.to_string())?;
    let hello = "GNUTELLA CONNECT/0.6\r\nUser-Agent: Fafnir/0.1\r\nAccept: application/x-gnutella2\r\nX-Hub: False\r\nX-Ultrapeer: False\r\n\r\n";
    s.write_all(hello.as_bytes()).await.map_err(|e| e.to_string())?;
    let mut buf = vec![];
    let head_end = loop {
        let mut b = [0u8; 2048];
        let n = s.read(&mut b).await.map_err(|e| e.to_string())?;
        if n == 0 { return Err("closed during handshake".into()); }
        buf.extend(&b[..n]);
        if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") { break i + 4; }
        if buf.len() > 16384 { return Err("handshake too long".into()); }
    };
    let head = String::from_utf8_lossy(&buf[..head_end]).to_string();
    let first = head.lines().next().unwrap_or("");
    if !first.contains(" 200") { return Err(format!("refused: {first}")); }
    if !head.to_lowercase().contains("application/x-gnutella2") { return Err("not a G2 hub".into()); }
    s.write_all(b"GNUTELLA/0.6 200 OK\r\nContent-Type: application/x-gnutella2\r\nX-Hub: False\r\n\r\n").await.map_err(|e| e.to_string())?;
    println!("\n{hub}: connected ({})", head.lines().find(|l| l.to_lowercase().starts_with("user-agent")).unwrap_or("no user agent"));
    let mut guid = [0u8; 16];
    // shortcut: GUID from the clock and PID, not a CSPRNG; fine for a probe, use a real RNG in the client.
    let seed = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_nanos() ^ (std::process::id() as u128) << 64;
    for (i, g) in guid.iter_mut().enumerate() { *g = (seed.rotate_left(i as u32 * 8) as u8) ^ (i as u8).wrapping_mul(97); }
    s.write_all(&query(search, guid).encode()).await.map_err(|e| e.to_string())?;
    println!("searched for {search:?}; listening for 30 s...");
    let mut rest = buf.split_off(head_end);
    let (mut counts, mut names) = (std::collections::BTreeMap::<String, usize>::new(), vec![]);
    let end = Instant::now() + Duration::from_secs(30);
    while Instant::now() < end {
        while let Some((p, used)) = Packet::decode(&rest)? {
            rest.drain(..used);
            *counts.entry(p.name()).or_default() += 1;
            match p.name.as_slice() {
                b"PI" => { s.write_all(&Packet::new("PO").encode()).await.map_err(|e| e.to_string())?; }
                b"QH2" => names.extend(hit_names(&p)),
                _ => {}
            }
        }
        let mut b = [0u8; 8192];
        match timeout(end.saturating_duration_since(Instant::now()), s.read(&mut b)).await {
            Ok(Ok(0)) => break,
            Ok(Ok(n)) => rest.extend(&b[..n]),
            Ok(Err(e)) => return Err(e.to_string()),
            Err(_) => break,
        }
    }
    println!("packets received: {counts:?}");
    println!("{} hits{}", names.len(), if names.is_empty() { "" } else { ":" });
    for n in names.iter().take(25) { println!("  {n}"); }
    if counts.is_empty() { Err("connected, but the hub sent nothing".into()) } else { Ok(()) }
}
