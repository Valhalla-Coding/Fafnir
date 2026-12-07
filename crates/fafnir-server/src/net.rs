//! Raw TCP for protocols Fafnir speaks itself (G2, Gnutella), under the same rules as HTTP:
//! VPN mode connects directly (gluetun's firewall is the only way out), proxy modes always go through the proxy.

use crate::settings::{Mode, Settings};
use tokio::{io::{AsyncReadExt, AsyncWriteExt}, net::TcpStream};

pub type Stream = Box<dyn Io>;
pub trait Io: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send {}
impl<T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send> Io for T {}

/// `addr` is host:port. The caller has already checked that the VPN is up in VPN mode.
pub async fn connect(s: &Settings, addr: &str) -> Result<Stream, String> {
    let (host, port) = addr.rsplit_once(':').and_then(|(h, p)| Some((h, p.parse::<u16>().ok()?))).ok_or("bad address")?;
    let p = &s.proxy;
    let proxy = (p.host.trim(), p.port);
    Ok(match s.mode {
        Mode::Vpn => Box::new(TcpStream::connect(addr).await.map_err(|e| e.to_string())?),
        Mode::Socks5 if p.user.is_empty() => Box::new(tokio_socks::tcp::Socks5Stream::connect(proxy, (host, port)).await.map_err(|e| format!("proxy: {e}"))?),
        Mode::Socks5 => Box::new(tokio_socks::tcp::Socks5Stream::connect_with_password(proxy, (host, port), &p.user, &p.password).await.map_err(|e| format!("proxy: {e}"))?),
        Mode::Socks4 if p.user.is_empty() => Box::new(tokio_socks::tcp::Socks4Stream::connect(proxy, (host, port)).await.map_err(|e| format!("proxy: {e}"))?),
        Mode::Socks4 => Box::new(tokio_socks::tcp::Socks4Stream::connect_with_userid(proxy, (host, port), &p.user).await.map_err(|e| format!("proxy: {e}"))?),
        Mode::Http => Box::new(http_connect(s, addr).await?),
    })
}

/// HTTP proxy tunnel (CONNECT).
async fn http_connect(s: &Settings, addr: &str) -> Result<TcpStream, String> {
    let p = &s.proxy;
    let mut t = TcpStream::connect((p.host.trim(), p.port)).await.map_err(|e| format!("proxy: {e}"))?;
    let auth = if p.user.is_empty() { String::new() } else {
        format!("Proxy-Authorization: Basic {}\r\n", b64(format!("{}:{}", p.user, p.password).as_bytes()))
    };
    t.write_all(format!("CONNECT {addr} HTTP/1.1\r\nHost: {addr}\r\n{auth}\r\n").as_bytes()).await.map_err(|e| e.to_string())?;
    let mut head = vec![];
    while !head.ends_with(b"\r\n\r\n") {
        let b = t.read_u8().await.map_err(|e| format!("proxy: {e}"))?;
        head.push(b);
        if head.len() > 8192 { return Err("proxy: answer too long".into()); }
    }
    let line = String::from_utf8_lossy(&head).lines().next().unwrap_or("").to_string();
    if line.split_whitespace().nth(1) != Some("200") { return Err(format!("proxy refused: {line}")); }
    Ok(t)
}

fn b64(data: &[u8]) -> String {
    const A: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    data.chunks(3).flat_map(|c| {
        let n = (c[0] as u32) << 16 | (*c.get(1).unwrap_or(&0) as u32) << 8 | *c.get(2).unwrap_or(&0) as u32;
        (0..4).map(move |i| if i <= c.len() { A[(n >> (18 - 6 * i) & 63) as usize] as char } else { '=' })
    }).collect()
}

#[cfg(test)]
mod tests {
    #[test]
    fn b64_matches_rfc4648() {
        assert_eq!(super::b64(b"user:pass"), "dXNlcjpwYXNz");
        assert_eq!(super::b64(b"ab"), "YWI=");
    }
}
