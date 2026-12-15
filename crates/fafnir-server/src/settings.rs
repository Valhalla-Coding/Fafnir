//! Settings kept in DATA_DIR/settings.json. Nothing here can turn on uploading: there is no such setting.
//! Share mode only changes what Fafnir tells hubs about its library; no file is ever sent.

use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, path::{Component, Path, PathBuf}};

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    /// No proxy. ("vpn" is what this was called before VPN and proxy became separate settings.)
    #[default]
    #[serde(alias = "vpn")]
    None,
    Socks4,
    Socks5,
    Http,
}

/// gluetun's tunnel. With one set, nothing leaves Fafnir unless the tunnel is up (the kill switch).
/// None with no proxy too: Fafnir connects directly, the user's explicit choice.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Tunnel {
    None,
    #[default]
    Wireguard,
    Openvpn,
    /// OpenVPN to VPN Gate's public servers, picked and switched by Fafnir.
    Auto,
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
    /// Where unfinished files (.part) live; empty = next to the finished ones.
    pub incomplete_dir: String,
    /// Optional folder per category (video, audio, images, documents, software, archives); missing = download_dir.
    pub category_dirs: BTreeMap<String, String>,
    /// Total download speed limit in KiB/s; 0 = no limit.
    pub download_limit_kib: u32,
    pub vpn: Tunnel,
    /// OpenVPN login, if the provider's .ovpn asks for one (auth-user-pass).
    pub openvpn_user: String,
    pub openvpn_password: String,
    /// Auto tunnel: two-letter country code to stay in; empty = any.
    pub auto_country: String,
    /// Auto tunnel: how many servers to test at once before picking one.
    pub auto_check: u32,
    /// The proxy, which also runs inside the tunnel when both are set.
    pub mode: Mode,
    pub proxy: Proxy,
    /// Extra tries after a download fails, a minute apart.
    pub retries: u32,
    /// Failed downloads leave the list after this many hours; 0 = they stay until removed.
    pub forget_failed_hours: u32,
    /// Page preferences (hidden columns, hidden add bar). Only the page reads them.
    pub ui: serde_json::Value,
    /// Share mode: hubs are told how many files the shared folder holds (count and size, as Shareaza does),
    /// but Fafnir answers no searches, accepts no connections and uploads nothing.
    pub share_mode: bool,
    /// The folder counted while share mode is on; empty = the download folder.
    pub share_dir: String,
    pub framefinder: FrameFinder,
}

/// FrameFinder finds videos that contain a reference frame, to remove them.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct FrameFinder {
    /// Frames skipped between two checked frames.
    pub skip: u32,
    /// Score (percent) that counts as a match.
    pub threshold: f32,
    /// Scan new videos in the Library folders by itself.
    pub auto_scan: bool,
    /// While auto-scanning, delete each video that matches.
    pub auto_delete: bool,
}

impl Default for FrameFinder {
    fn default() -> Self { FrameFinder { skip: 4, threshold: 70.0, auto_scan: false, auto_delete: false } }
}

pub const CATEGORIES: &[(&str, &[&str])] = &[
    ("video", &["mp4", "mkv", "avi", "mov", "wmv", "flv", "webm", "m4v", "mpg", "mpeg", "ts", "3gp"]),
    ("audio", &["mp3", "flac", "ogg", "opus", "wav", "m4a", "aac", "wma"]),
    ("images", &["jpg", "jpeg", "png", "gif", "webp", "bmp", "tif", "tiff", "heic"]),
    ("documents", &["pdf", "epub", "mobi", "doc", "docx", "odt", "txt", "rtf", "cbz", "cbr"]),
    ("software", &["exe", "msi", "apk", "dmg", "deb", "rpm", "appimage", "iso"]),
    ("archives", &["zip", "rar", "7z", "tar", "gz", "bz2", "xz"]),
];

pub fn category(file_name: &str) -> Option<&'static str> {
    let ext = Path::new(file_name).extension()?.to_string_lossy().to_lowercase();
    CATEGORIES.iter().find(|(_, exts)| exts.contains(&ext.as_str())).map(|(c, _)| *c)
}

impl Default for Settings {
    fn default() -> Self {
        Settings { download_dir: "Fafnir".into(), incomplete_dir: String::new(), category_dirs: BTreeMap::new(), download_limit_kib: 0, vpn: Tunnel::Wireguard, openvpn_user: String::new(), openvpn_password: String::new(), auto_country: String::new(), auto_check: 5, mode: Mode::None, proxy: Proxy::default(), retries: 3, forget_failed_hours: 0, ui: serde_json::Value::Null, share_mode: false, share_dir: String::new(), framefinder: FrameFinder::default() }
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
        safe_subdir(&self.incomplete_dir).ok_or("In-progress folder must be a folder inside the download root")?;
        safe_subdir(&self.share_dir).ok_or("Shared folder must be a folder inside the download root")?;
        for (cat, dir) in &self.category_dirs {
            if !CATEGORIES.iter().any(|(c, _)| c == cat) { return Err(format!("Unknown category {cat}")); }
            safe_subdir(dir).ok_or_else(|| format!("The {cat} folder must be a folder inside the download root"))?;
        }
        if !(self.auto_country.is_empty() || self.auto_country.len() == 2 && self.auto_country.chars().all(|c| c.is_ascii_alphabetic())) { return Err("Country must be a two-letter code".into()); }
        if !(1..=30).contains(&self.auto_check) { return Err("Servers to test at once must be 1 to 30".into()); }
        if !(1.0..=100.0).contains(&self.framefinder.threshold) { return Err("A FrameFinder match must be 1 to 100 %".into()); }
        if self.framefinder.skip > 500 { return Err("FrameFinder can skip at most 500 frames".into()); }
        if self.ui.to_string().len() > 16_384 { return Err("Page preferences are too big".into()); }
        if self.mode != Mode::None {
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

    pub fn incomplete_path(&self, root: &Path) -> PathBuf {
        if self.incomplete_dir.trim().is_empty() { self.download_path(root) } else { root.join(safe_subdir(&self.incomplete_dir).unwrap_or_default()) }
    }

    pub fn share_path(&self, root: &Path) -> PathBuf {
        if self.share_dir.trim().is_empty() { self.download_path(root) } else { root.join(safe_subdir(&self.share_dir).unwrap_or_default()) }
    }

    /// Where a finished file goes: its category's folder if one is set, else the download folder.
    pub fn final_path(&self, root: &Path, file_name: &str) -> PathBuf {
        category(file_name).and_then(|c| self.category_dirs.get(c)).filter(|d| !d.trim().is_empty())
            .and_then(|d| safe_subdir(d)).map_or_else(|| self.download_path(root), |d| root.join(d))
    }

    /// Proxy URL for reqwest; socks5h so DNS lookups go through the proxy too.
    pub fn proxy_url(&self) -> Option<String> {
        // socks4a / socks5h: the proxy resolves names, so DNS lookups don't leave outside it.
        let scheme = match self.mode { Mode::None => return None, Mode::Socks4 => "socks4a", Mode::Socks5 => "socks5h", Mode::Http => "http" };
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
    fn categories_route_finished_files() {
        let mut s = Settings::default();
        s.category_dirs.insert("video".into(), "Film".into());
        let root = Path::new("/dl");
        assert_eq!(s.final_path(root, "a.MKV"), Path::new("/dl/Film"));
        assert_eq!(s.final_path(root, "a.pdf"), Path::new("/dl/Fafnir"));
        assert_eq!(s.incomplete_path(root), Path::new("/dl/Fafnir"));
        s.category_dirs.insert("video".into(), "../x".into());
        assert!(s.validate().is_err());
        s.category_dirs.clear();
        s.category_dirs.insert("bogus".into(), "x".into());
        assert!(s.validate().is_err());
    }

    #[test]
    fn socks4_uses_remote_dns() {
        let s = Settings { mode: Mode::Socks4, proxy: Proxy { host: "p".into(), port: 1080, ..Default::default() }, ..Default::default() };
        assert_eq!(s.proxy_url().unwrap(), "socks4a://p:1080");
        assert!(reqwest::Proxy::all(s.proxy_url().unwrap()).is_ok());
    }

    #[test]
    fn validate_needs_a_proxy_host() {
        let mut s = Settings { mode: Mode::Http, ..Default::default() };
        assert!(Settings { vpn: Tunnel::None, ..Default::default() }.validate().is_ok()); // direct, the user's choice
        let old: Settings = serde_json::from_str(r#"{"mode":"vpn"}"#).unwrap(); // settings.json from before the split
        assert_eq!((old.vpn, old.mode), (Tunnel::Wireguard, Mode::None));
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
