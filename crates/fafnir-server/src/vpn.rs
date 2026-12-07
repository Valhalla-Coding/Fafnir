//! The connection log shown in Settings > Connection, and turning a WireGuard .conf into gluetun's
//! runtime settings (gluetun reads wg0.conf only at its own start, so a new file is pushed over its API).

use serde_json::{Value, json};
use std::{collections::VecDeque, sync::Mutex};

static LOG: Mutex<VecDeque<Value>> = Mutex::new(VecDeque::new());

/// level: "info", "warn" or "error".
pub fn log(level: &str, msg: impl Into<String>) {
    let msg = msg.into();
    eprintln!("[{level}] {msg}");
    let t = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs());
    let mut l = LOG.lock().unwrap();
    if l.len() >= 300 { l.pop_front(); }
    l.push_back(json!({ "t": t, "level": level, "msg": msg }));
}

pub fn entries() -> Vec<Value> { LOG.lock().unwrap().iter().cloned().collect() }

/// gluetun's PUT /v1/vpn/settings body for a custom WireGuard server, from a provider's .conf.
pub fn wireguard_settings(conf: &str) -> Result<Value, String> {
    let get = |key: &str| conf.lines().filter_map(|l| l.split_once('='))
        .find(|(k, _)| k.trim().eq_ignore_ascii_case(key)).map(|(_, v)| v.trim().to_string());
    let key = get("PrivateKey").ok_or("the file has no PrivateKey")?;
    let public = get("PublicKey").ok_or("the file has no peer PublicKey")?;
    let endpoint = get("Endpoint").ok_or("the file has no peer Endpoint")?;
    let (host, port) = endpoint.rsplit_once(':').ok_or("the Endpoint has no port")?;
    let host = host.trim_matches(['[', ']']);
    if host.parse::<std::net::IpAddr>().is_err() {
        return Err(format!("gluetun needs the Endpoint as an IP address, not a name ({host}); ask your provider for an IP config"));
    }
    let port: u16 = port.parse().map_err(|_| "the Endpoint port isn't a number")?;
    // gluetun runs IPv4 only by default; an IPv6 address in the list would make it refuse the settings.
    let addresses: Vec<String> = get("Address").unwrap_or_default().split(',').map(str::trim).filter(|a| !a.is_empty() && !a.contains(':'))
        .map(|a| if a.contains('/') { a.to_string() } else { format!("{a}/32") }).collect();
    if addresses.is_empty() { return Err("the file has no IPv4 Address".into()); }
    let mut wg = json!({ "private_key": key, "addresses": addresses });
    if let Some(psk) = get("PresharedKey") { wg["pre_shared_key"] = json!(psk); }
    Ok(json!({
        "type": "wireguard",
        "wireguard": wg,
        "provider": { "server_selection": { "wireguard": { "endpoint_ip": host, "endpoint_port": port, "public_key": public } } },
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wireguard_conf_to_gluetun() {
        let conf = "[Interface]\nPrivateKey = abc=\nAddress = 10.64.0.2/32, fc00::2/128\nDNS = 10.64.0.1\n\n[Peer]\nPublicKey = xyz=\nPresharedKey = psk=\nAllowedIPs = 0.0.0.0/0\nEndpoint = 185.65.134.10:51820\n";
        let v = wireguard_settings(conf).unwrap();
        assert_eq!(v["wireguard"]["addresses"], json!(["10.64.0.2/32"]));
        assert_eq!(v["wireguard"]["pre_shared_key"], "psk=");
        assert_eq!(v["provider"]["server_selection"]["wireguard"], json!({ "endpoint_ip": "185.65.134.10", "endpoint_port": 51820, "public_key": "xyz=" }));
        assert!(wireguard_settings(&conf.replace("185.65.134.10", "se.example.net")).unwrap_err().contains("IP address"));
        assert!(wireguard_settings("[Interface]\n").is_err());
    }
}
