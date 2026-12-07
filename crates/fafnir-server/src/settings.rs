//! Settings kept in DATA_DIR/settings.json. Nothing here can turn on uploading: there is no such setting.

use serde::{Deserialize, Serialize};
use std::path::{Component, Path, PathBuf};

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    /// All traffic leaves through gluetun's tunnel (WireGuard or OpenVPN).
    #[default]
    Vpn,
    Socks5,
    Http,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Proxy {
    pub host: String,
    pub port: u16,
    pub user: String,
    pub password: String,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    /// Folder for downloads, relative to DOWNLOAD_ROOT.
    pub download_dir: String,
    pub mode: Mode,
    pub proxy: Proxy,
}

impl Default for Settings {
    fn default() -> Self {
        Settings { download_dir: "Fafnir".into(), mode: Mode::Vpn, proxy: Proxy::default() }
    }
}

impl Settings {
    pub fn load(data_dir: &Path) -> Settings {
        std::fs::read(data_dir.join("settings.json")).ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default()
    }

    pub fn save(&self, data_dir: &Path) -> std::io::Result<()> {
        let tmp = data_dir.join("settings.json.tmp");
        std::fs::write(&tmp, serde_json::to_vec_pretty(self)?)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt; // holds the proxy password
            std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600))?;
        }
        std::fs::rename(tmp, data_dir.join("settings.json"))
    }

    /// Rejects anything a browser could send that is not usable.
    pub fn validate(&self) -> Result<(), String> {
        safe_subdir(&self.download_dir).ok_or("Download folder must be a folder inside the download root")?;
        if self.mode != Mode::Vpn {
            if self.proxy.host.trim().is_empty() || self.proxy.host.contains(['/', ' ', '@']) {
                return Err("Proxy host is missing or not a host name".into());
            }
            if self.proxy.port == 0 {
                return Err("Proxy port is missing".into());
            }
        }
        Ok(())
    }

    pub fn download_path(&self, root: &Path) -> PathBuf {
        root.join(safe_subdir(&self.download_dir).unwrap_or_default())
    }

    /// Proxy URL for reqwest; socks5h so DNS lookups go through the proxy too.
    pub fn proxy_url(&self) -> Option<String> {
        let scheme = match self.mode { Mode::Vpn => return None, Mode::Socks5 => "socks5h", Mode::Http => "http" };
        let p = &self.proxy;
        let auth = if p.user.is_empty() { String::new() } else { format!("{}:{}@", enc(&p.user), enc(&p.password)) };
        Some(format!("{scheme}://{auth}{}:{}", p.host.trim(), p.port))
    }
}

fn enc(s: &str) -> String {
    s.bytes().map(|b| if b.is_ascii_alphanumeric() || b"-._~".contains(&b) { (b as char).to_string() } else { format!("%{b:02X}") }).collect()
}

/// A relative path with no `..`, root or drive parts; empty means the root itself.
pub fn safe_subdir(s: &str) -> Option<PathBuf> {
    let p = Path::new(s.trim().trim_matches('/'));
    p.components().all(|c| matches!(c, Component::Normal(_))).then(|| p.to_path_buf())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn subdir_stays_inside_root() {
        assert_eq!(safe_subdir("Ny mapp/Fafnir"), Some(PathBuf::from("Ny mapp/Fafnir")));
        assert_eq!(safe_subdir("/Fafnir/"), Some(PathBuf::from("Fafnir")));
        assert_eq!(safe_subdir(""), Some(PathBuf::new()));
        assert!(safe_subdir("../etc").is_none() && safe_subdir("a/../../b").is_none());
    }

    #[test]
    fn proxy_url_escapes_credentials() {
        let s = Settings { mode: Mode::Socks5, proxy: Proxy { host: "p.example".into(), port: 1080, user: "me".into(), password: "a@b:c".into() }, ..Default::default() };
        assert_eq!(s.proxy_url().unwrap(), "socks5h://me:a%40b%3Ac@p.example:1080");
        assert!(Settings::default().proxy_url().is_none());
    }

    #[test]
    fn validate_needs_a_proxy_host() {
        let mut s = Settings { mode: Mode::Http, ..Default::default() };
        assert!(s.validate().is_err());
        s.proxy = Proxy { host: "10.0.0.1".into(), port: 8080, ..Default::default() };
        assert!(s.validate().is_ok());
    }

    #[test]
    fn save_and_load_round_trip() {
        let dir = std::env::temp_dir().join(format!("fafnir_settings_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let s = Settings { download_dir: "x/y".into(), ..Default::default() };
        s.save(&dir).unwrap();
        assert_eq!(Settings::load(&dir), s);
        let _ = std::fs::remove_dir_all(dir);
    }
}
