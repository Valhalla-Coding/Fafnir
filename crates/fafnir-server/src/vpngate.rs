//! Auto VPN: VPN Gate's public list of volunteer OpenVPN servers (www.vpngate.net, academic project,
//! login vpn/vpn). Fafnir ranks the list, connects to the best server, and moves on when one fails.
//! The list can only be fetched while a tunnel is up (the kill switch), so it is cached in DATA_DIR;
//! the Docker image carries a copy fetched at build time for the very first start.

use base64::Engine;
use serde::Serialize;
use std::{collections::HashSet, path::Path, time::Instant};

pub const LIST_URLS: &[&str] = &["https://www.vpngate.net/api/iphone/", "http://www.vpngate.net/api/iphone/"];
/// Where the Dockerfile puts the list it fetched at build time.
pub const SEED: &str = "/usr/share/fafnir/vpngate.csv";
/// A server that hasn't brought the tunnel up by then is skipped.
pub const CONNECT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(45);
/// Refresh the list this often while the tunnel is up.
pub const REFRESH: std::time::Duration = std::time::Duration::from_secs(3 * 3600);

#[derive(Clone, Debug, Serialize)]
pub struct Server {
    pub host: String,
    pub ip: String,
    pub score: u64,
    pub ping: u32,
    /// bits per second
    pub speed: u64,
    pub country: String,
    pub cc: String,
    #[serde(skip)]
    pub ovpn: String,
}

#[derive(Default)]
pub struct Auto {
    pub list: Vec<Server>,
    pub fetched: Option<Instant>,
    /// IP of the server gluetun was last told to use, and when.
    pub current: Option<(String, Instant)>,
    /// Servers that failed this round; cleared when none are left.
    pub bad: HashSet<String>,
}

impl Auto {
    /// The cached list if there is one, else the copy built into the image.
    pub fn load(data_dir: &Path) -> Auto {
        let list = [data_dir.join("vpngate.csv"), SEED.into()].iter()
            .filter_map(|p| std::fs::read_to_string(p).ok()).map(|t| parse(&t)).find(|l| !l.is_empty()).unwrap_or_default();
        Auto { list, ..Default::default() }
    }

    /// The `n` best servers not yet failed, in `cc` if set (two-letter code; empty = any country).
    pub fn candidates(&mut self, cc: &str, n: usize) -> Vec<Server> {
        let fits = |s: &&Server| cc.is_empty() || s.cc.eq_ignore_ascii_case(cc);
        if !self.list.iter().filter(fits).any(|s| !self.bad.contains(&s.ip)) { self.bad.clear(); }
        self.list.iter().filter(fits).filter(|s| !self.bad.contains(&s.ip)).take(n.max(1)).cloned().collect()
    }

    pub fn use_server(&mut self, s: &Server) { self.current = Some((s.ip.clone(), Instant::now())); }
}

impl Server {
    /// `ip:port` of the server's OpenVPN TCP listener; None for UDP servers, which can't be tested by connecting.
    pub fn tcp_addr(&self) -> Option<String> {
        if !self.ovpn.lines().any(|l| l.split_whitespace().eq(["proto", "tcp"]) || l.split_whitespace().eq(["proto", "tcp-client"])) { return None; }
        let port = self.ovpn.lines().find_map(|l| l.strip_prefix("remote "))?.split_whitespace().nth(1)?;
        Some(format!("{}:{}", self.ip, port))
    }
}

/// Parses VPN Gate's CSV: `*vpn_servers`, a `#HostName,IP,Score,Ping,Speed,CountryLong,CountryShort,...` header,
/// rows ending in the base64 .ovpn, then `*`. Best score first.
pub fn parse(text: &str) -> Vec<Server> {
    let mut out: Vec<Server> = text.lines().filter(|l| !l.starts_with(['*', '#']) && !l.trim().is_empty()).filter_map(|l| {
        let f: Vec<&str> = l.trim_end().split(',').collect();
        if f.len() < 15 { return None; }
        let raw = base64::engine::general_purpose::STANDARD.decode(f[f.len() - 1]).ok()?;
        let ovpn = clean(&String::from_utf8(raw).ok()?)?;
        Some(Server { host: f[0].into(), ip: f[1].parse::<std::net::Ipv4Addr>().ok()?.to_string(), score: f[2].parse().ok()?, ping: f[3].parse().unwrap_or(0), speed: f[4].parse().unwrap_or(0), country: f[5].into(), cc: f[6].into(), ovpn })
    }).collect();
    out.sort_by_key(|s| std::cmp::Reverse(s.score));
    out
}

/// The list comes from the internet and gluetun runs OpenVPN as root, so only plain connection
/// directives and the certificate blocks are kept: never scripts, plugins or management.
fn clean(ovpn: &str) -> Option<String> {
    const KEEP: &[&str] = &["dev", "proto", "remote", "cipher", "data-ciphers", "auth", "resolv-retry", "nobind", "persist-key", "persist-tun", "client", "verb", "remote-cert-tls", "tls-client", "comp-lzo", "float"];
    const BLOCKS: &[&str] = &["ca", "cert", "key", "tls-auth", "tls-crypt"];
    let (mut out, mut block) = (String::new(), None::<&str>);
    for line in ovpn.lines().map(str::trim) {
        if let Some(b) = block {
            out.push_str(line); out.push('\n');
            if line == format!("</{b}>") { block = None; }
            continue;
        }
        if let Some(b) = BLOCKS.iter().find(|b| line == format!("<{b}>")) { block = Some(b); out.push_str(line); out.push('\n'); continue; }
        let word = line.split_whitespace().next().unwrap_or("");
        if KEEP.contains(&word) { out.push_str(line); out.push('\n'); }
    }
    (block.is_none() && out.lines().any(|l| l.starts_with("remote "))).then_some(out + "auth-user-pass\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_ranks_and_cleans() {
        let b64 = |s: &str| base64::engine::general_purpose::STANDARD.encode(s);
        let good = "dev tun\nproto tcp\nremote 1.2.3.4 443\ncipher AES-128-CBC\nup /bin/evil.sh\nscript-security 2\n<ca>\nX\n</ca>\n";
        let text = format!("*vpn_servers\n#HostName,IP,Score,Ping,Speed,CountryLong,CountryShort,NumVpnSessions,Uptime,TotalUsers,TotalTraffic,LogType,Operator,Message,OpenVPN_ConfigData_Base64\n\
            a,1.2.3.4,100,20,5000000,Japan,JP,1,1,1,1,2weeks,op,,{}\n\
            b,5.6.7.8,900,30,9000000,Korea Republic of,KR,1,1,1,1,2weeks,op,,{}\n\
            bad,not-an-ip,999,1,1,X,XX,1,1,1,1,x,op,,{}\n*\n", b64(good), b64(good), b64(good));
        let l = parse(&text);
        assert_eq!(l.iter().map(|s| s.ip.as_str()).collect::<Vec<_>>(), ["5.6.7.8", "1.2.3.4"]);
        assert!(!l[0].ovpn.contains("evil") && !l[0].ovpn.contains("script-security"));
        assert!(l[0].ovpn.contains("<ca>\nX\n</ca>") && l[0].ovpn.ends_with("auth-user-pass\n"));
        assert_eq!(l[0].tcp_addr().as_deref(), Some("5.6.7.8:443"));
        let mut a = Auto { list: l, ..Default::default() };
        let ips = |v: Vec<Server>| v.into_iter().map(|s| s.ip).collect::<Vec<_>>();
        assert_eq!(ips(a.candidates("jp", 5)), ["1.2.3.4"]);
        assert_eq!(ips(a.candidates("", 5)), ["5.6.7.8", "1.2.3.4"]);
        a.bad.insert("5.6.7.8".into());
        assert_eq!(ips(a.candidates("", 1)), ["1.2.3.4"]);
        a.bad.insert("1.2.3.4".into());
        assert_eq!(ips(a.candidates("", 1)), ["5.6.7.8"]); // all failed: start the round over
    }
}
