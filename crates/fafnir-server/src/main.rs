//! Fafnir web server: settings, connection guard and HTTP(S) downloads.

mod downloads;
mod g2udp;
mod media;
mod gnutella2;
mod net;
mod settings;
mod torrents;
mod vpn;
mod vpngate;

use axum::{
    Json, Router,
    extract::{Path as UrlPath, Query, State},
    http::StatusCode,
    routing::{delete, get, post, put},
};
use downloads::Downloads;
use serde::Deserialize;
use serde_json::{Value, json};
use settings::{Settings, Tunnel};
use std::{env, path::PathBuf, sync::{Arc, Mutex}};

struct App {
    data_dir: PathBuf,
    download_root: PathBuf,
    vpn_dir: PathBuf,
    gluetun_url: String,
    gluetun_key: Option<String>,
    settings: Mutex<Settings>,
    downloads: Arc<Downloads>,
    limiter: Arc<downloads::Limiter>,
    torrents: torrents::Torrents,
    g2: gnutella2::G2,
    g1: gnutella2::G2,
    auto: Mutex<vpngate::Auto>,
    scan: media::Scans,
}

type Res = Result<Json<Value>, (StatusCode, String)>;

fn bad(msg: impl Into<String>) -> (StatusCode, String) { (StatusCode::BAD_REQUEST, msg.into()) }

fn var(k: &str, default: &str) -> String {
    env::var(k).ok().filter(|v| !v.is_empty()).unwrap_or_else(|| default.into())
}

#[tokio::main]
async fn main() {
    let data_dir: PathBuf = var("DATA_DIR", "./data").into();
    std::fs::create_dir_all(&data_dir).expect("DATA_DIR must be writable");
    let app = Arc::new(App {
        settings: Mutex::new(Settings::load(&data_dir)),
        data_dir: data_dir.clone(),
        download_root: var("DOWNLOAD_ROOT", "./downloads").into(),
        vpn_dir: var("VPN_DIR", "./data/vpn").into(),
        gluetun_url: var("GLUETUN_URL", "http://127.0.0.1:8000"),
        gluetun_key: env::var("GLUETUN_API_KEY").ok().filter(|v| !v.is_empty()),
        downloads: Arc::default(),
        limiter: Arc::default(),
        torrents: Default::default(),
        g2: Default::default(),
        g1: gnutella2::G2::g1(),
        auto: Mutex::new(vpngate::Auto::load(&data_dir)),
        scan: Default::default(),
    });
    app.limiter.set(app.settings.lock().unwrap().download_limit_kib);
    tokio::spawn(watch_tunnel(app.clone()));
    tokio::spawn(keep_gnutella(app.clone()));
    tokio::spawn(media::auto_scan(app.clone()));
    let router = Router::new()
        .route("/", get(|| async { axum::response::Html(include_str!("../static/index.html")) }))
        .route("/healthz", get(|| async { "ok" }))
        .route("/api/status", get(status))
        .route("/api/settings", get(get_settings).put(put_settings))
        .route("/api/folders", get(folders))
        .route("/api/vpn/{kind}", put(put_vpn_file))
        .route("/api/vpn/reconnect", post(reconnect))
        .route("/api/vpngate", get(vpngate_list))
        .route("/api/vpngate/next", post(vpngate_next))
        .route("/api/log", get(|| async { Json(json!(vpn::entries())) }))
        .route("/api/downloads", get(list_downloads).post(add_download))
        .route("/api/downloads/{id}/cancel", post(cancel_download))
        .route("/api/downloads/{id}/retry", post(retry_download))
        .route("/api/downloads/{id}", delete(remove_download))
        .route("/api/library", get(library))
        .route("/api/library/file", get(library_file))
        .route("/api/media/info", get(media::info))
        .route("/api/media/play", get(media::play))
        .route("/api/media/frame", get(media::frame))
        .route("/api/frame/refs", get(media::refs).post(media::ref_from_video))
        .route("/api/frame/refs/{name}", get(media::ref_file).put(media::ref_upload).delete(media::ref_delete))
        .route("/api/frame/scan", get(media::scan_status).post(media::scan))
        .route("/api/frame/scan/stop", post(media::scan_stop))
        .route("/api/library/delete", post(media::delete_files))
        .route("/api/torrents", get(list_torrents).post(add_torrent_link))
        .route("/api/torrents/file", post(add_torrent_file))
        .route("/api/torrents/{id}", delete(remove_torrent))
        .route("/api/{net}/search", post(g2_search))
        .route("/api/{net}/search/{id}", get(g2_results))
        .route("/api/{net}/download", post(g2_download))
        .layer(axum::extract::DefaultBodyLimit::max(10 * 1024 * 1024))
        .with_state(app);
    let addr = format!("0.0.0.0:{}", var("PORT", "8080"));
    let listener = tokio::net::TcpListener::bind(&addr).await.expect("bind");
    println!("Fafnir listening on {addr}");
    axum::serve(listener, router).await.expect("server");
}

// ---------- gluetun ----------

async fn gluetun(app: &App, method: reqwest::Method, path: &str, body: Option<Value>) -> Option<Value> {
    let client = reqwest::Client::builder().no_proxy().build().ok()?;
    let mut req = client.request(method, format!("{}{path}", app.gluetun_url)).timeout(std::time::Duration::from_secs(5));
    if let Some(k) = &app.gluetun_key { req = req.header("X-API-Key", k); }
    if let Some(b) = body { req = req.json(&b); }
    let r = req.send().await.ok()?;
    if !r.status().is_success() { return None; }
    r.json().await.ok()
}

/// Like gluetun(), but says why it failed, for the connection log.
async fn gluetun_put(app: &App, path: &str, body: Value) -> Result<String, String> {
    let client = reqwest::Client::builder().no_proxy().build().map_err(|e| e.to_string())?;
    let mut req = client.put(format!("{}{path}", app.gluetun_url)).timeout(std::time::Duration::from_secs(10)).json(&body);
    if let Some(k) = &app.gluetun_key { req = req.header("X-API-Key", k); }
    let r = req.send().await.map_err(|_| no_gluetun(app))?;
    let (ok, code, text) = (r.status().is_success(), r.status(), r.text().await.unwrap_or_default());
    if ok { Ok(text.trim().to_string()) } else if code == StatusCode::UNAUTHORIZED { Err("gluetun refused the API key (GLUETUN_API_KEY must match on both containers)".into()) } else { Err(format!("gluetun said {code}: {}", text.trim())) }
}

fn no_gluetun(app: &App) -> String {
    format!("gluetun isn't answering at {}. With Docker, the gluetun container has stopped or is restarting (docker compose logs gluetun). Run on its own (cargo run), Fafnir has no tunnel at all: pick None or a proxy to connect without one.", app.gluetun_url)
}

/// VPN_DIR as gluetun sees it (compose mounts it at /gluetun/wireguard). boot.ovpn there is the last OpenVPN
/// file Fafnir chose, which gluetun loads when it starts (OPENVPN_CUSTOM_CONFIG), so a restart reuses a working one.
const GLUETUN_DIR: &str = "/gluetun/wireguard";

fn write_private(path: &std::path::Path, text: &str) -> std::io::Result<()> {
    std::fs::create_dir_all(path.parent().unwrap_or(path))?;
    std::fs::write(path, text)?;
    #[cfg(unix)]
    { use std::os::unix::fs::PermissionsExt; let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)); } // best effort: Docker Desktop's Windows mounts refuse chmod
    Ok(())
}

/// Sends the chosen tunnel and its file to gluetun and restarts the tunnel: no restart of anything else.
async fn apply_tunnel(app: &App) {
    let s = app.settings.lock().unwrap().clone();
    let body = match s.vpn {
        Tunnel::None => {
            vpn::log("info", if s.mode == settings::Mode::None { "No VPN tunnel and no proxy: Fafnir connects directly." } else { "No VPN tunnel: traffic goes through the proxy only." });
            return;
        }
        Tunnel::Wireguard => match std::fs::read_to_string(app.vpn_dir.join("wg0.conf")) {
            Err(_) => return vpn::log("warn", "WireGuard is picked but no .conf file is saved yet. Choose one above."),
            Ok(conf) => match vpn::wireguard_settings(&conf) {
                Ok(b) => b,
                Err(e) => return vpn::log("error", format!("The WireGuard file can't be used: {e}.")),
            },
        },
        Tunnel::Auto => {
            let Some(srv) = auto_pick(app, &s).await else { return vpn::log("warn", "Auto: no VPN Gate servers are known yet. Pick OpenVPN with one .ovpn file once; while that tunnel is up Fafnir fetches the list."); };
            // a new file name per server: gluetun ignores a settings update whose fields are all equal ("settings left unchanged")
            let file = format!("auto-{}.ovpn", srv.ip);
            if let Ok(rd) = std::fs::read_dir(&app.vpn_dir) {
                for e in rd.flatten() { let n = e.file_name().to_string_lossy().into_owned(); if n.starts_with("auto") && n.ends_with(".ovpn") && n != file { let _ = std::fs::remove_file(e.path()); } }
            }
            if let Err(e) = write_private(&app.vpn_dir.join(&file), &srv.ovpn).and_then(|_| write_private(&app.vpn_dir.join("boot.ovpn"), &srv.ovpn)) { return vpn::log("error", format!("Auto: can't save the server's file: {e}")); }
            vpn::log("info", format!("Auto: trying {} {} (score {}, ping {} ms, {:.0} Mbit/s).", srv.country, srv.ip, srv.score, srv.ping, srv.speed as f64 / 1e6));
            json!({ "type": "openvpn", "openvpn": { "config_file_path": format!("{GLUETUN_DIR}/{file}"), "user": "vpn", "password": "vpn" } })
        }
        Tunnel::Openvpn => {
            let Ok(mut conf) = std::fs::read_to_string(app.vpn_dir.join("custom.ovpn")) else { return vpn::log("warn", "OpenVPN is picked but no .ovpn file is saved yet. Choose one above."); };
            match remote_ips(&conf).await { // files saved before host names were converted at upload
                Ok(c) if c != conf => { let _ = write_private(&app.vpn_dir.join("custom.ovpn"), &c); conf = c; }
                Ok(_) => {}
                Err(e) => return vpn::log("error", e),
            }
            let _ = write_private(&app.vpn_dir.join("boot.ovpn"), &conf);
            json!({ "type": "openvpn", "openvpn": { "config_file_path": format!("{GLUETUN_DIR}/custom.ovpn"), "user": s.openvpn_user, "password": s.openvpn_password } })
        }
    };
    let name = match s.vpn { Tunnel::Wireguard => "WireGuard", Tunnel::Auto => "Auto (VPN Gate)", _ => "OpenVPN" };
    let out = match gluetun_put(app, "/v1/vpn/settings", body).await {
        Err(e) => return vpn::log("error", e),
        Ok(out) => { vpn::log("info", format!("Sent the {name} settings to gluetun{}.", if out.is_empty() { String::new() } else { format!(" ({out})") })); out }
    };
    // gluetun restarts a running tunnel itself when the settings changed (it answers "running"); a second restart
    // right after can leave OpenVPN's old routes behind ("route already exists").
    if out.contains("running") { return vpn::log("info", format!("Reconnecting the {name} tunnel.")); }
    let restart = async {
        gluetun_put(app, "/v1/vpn/status", json!({ "status": "stopped" })).await?;
        gluetun_put(app, "/v1/vpn/status", json!({ "status": "running" })).await
    };
    match restart.await {
        Ok(_) => vpn::log("info", format!("Reconnecting the {name} tunnel.")),
        Err(e) => vpn::log("error", format!("Couldn't restart the tunnel: {e}")),
    }
}

/// Logs every change in gluetun's reachability and tunnel state, and sends Fafnir's tunnel settings
/// each time gluetun (re)appears, so its own VPN_TYPE and start-up files don't matter.
async fn watch_tunnel(app: Arc<App>) {
    let (mut last, mut misses) = (String::from("start"), 0);
    loop {
        let tunnel = app.settings.lock().unwrap().vpn.clone();
        let mut ip = None;
        let mut now = if tunnel == Tunnel::None { "off".to_string() } else {
            match tunnel_state(&app).await {
                None => "unreachable".into(),
                Some((st, i)) if st == "running" => { ip = i; if ip.is_some() { "up".into() } else { "connecting".into() } }
                Some((st, _)) => st,
            }
        };
        // gluetun's API starts a few seconds after the container: only a lasting silence counts.
        misses = if now == "unreachable" { misses + 1 } else { 0 };
        if now == "unreachable" && misses < 4 && last == "start" { now = last.clone(); }
        if now != last {
            match now.as_str() {
                "off" => {}
                "unreachable" => vpn::log("error", no_gluetun(&app)),
                "up" => {
                    let v = ip.unwrap_or_default();
                    let place = [v["city"].as_str(), v["country"].as_str()].into_iter().flatten().collect::<Vec<_>>().join(", ");
                    vpn::log("info", format!("Tunnel is up: public IP {} {}.", v["public_ip"].as_str().unwrap_or(""), if place.is_empty() { String::new() } else { format!("({place})") }).replace(" .", "."));
                }
                "connecting" => vpn::log("warn", "gluetun is trying to connect, but the tunnel isn't up yet. If this lasts, the VPN server may be offline or refusing the login; gluetun's own log (docker compose logs gluetun) says why. The kill switch holds all traffic meanwhile."),
                st => vpn::log("warn", format!("Tunnel is {st}. The kill switch holds all traffic until it is up.")),
            }
            if now == "up" && last == "start" {
                // Fafnir restarted while gluetun kept a working tunnel: keep it. Auto remembers which server it is.
                if tunnel == Tunnel::Auto {
                    let ip = std::fs::read_to_string(app.vpn_dir.join("boot.ovpn")).ok().and_then(|c| c.lines().find_map(|l| l.strip_prefix("remote ")?.split_whitespace().next().map(String::from)));
                    if let Some(ip) = ip { app.auto.lock().unwrap().current = Some((ip, std::time::Instant::now())); }
                }
            } else if last == "unreachable" || last == "start" { if now != "unreachable" && now != "off" { apply_tunnel(&app).await; } }
            last = now.clone();
        }
        if tunnel == Tunnel::Auto && now != "unreachable" { auto_tick(&app, now == "up").await; }
        tokio::time::sleep(std::time::Duration::from_secs(5)).await;
    }
}

/// Auto tunnel: skip a server that doesn't come up (or drops) within the timeout; refresh the list while up.
async fn auto_tick(app: &Arc<App>, up: bool) {
    let (stuck, stale) = {
        let mut a = app.auto.lock().unwrap();
        if up { if let Some((_, t)) = &mut a.current { *t = std::time::Instant::now(); } } // the timeout counts from the last moment it was up
        let stuck = !up && a.current.as_ref().is_some_and(|(_, t)| t.elapsed() > vpngate::CONNECT_TIMEOUT);
        if stuck { if let Some((ip, _)) = a.current.clone() { a.bad.insert(ip); } }
        (stuck, up && a.fetched.is_none_or(|t| t.elapsed() > vpngate::REFRESH))
    };
    if stuck {
        vpn::log("warn", format!("Auto: that server didn't give a working tunnel within {} s. Trying the next one.", vpngate::CONNECT_TIMEOUT.as_secs()));
        apply_tunnel(app).await;
    }
    if stale {
        app.auto.lock().unwrap().fetched = Some(std::time::Instant::now()); // one try per period, even if it fails
        let app = app.clone();
        tokio::spawn(async move { refresh_vpngate(&app).await });
    }
}

/// Tests the best `auto_check` servers at once (TCP connect to their OpenVPN port, 5 s) and takes the
/// quickest that answered. If none answered (or they're all UDP), the best by VPN Gate's score.
/// Tests only get out while a tunnel is up: with it down, gluetun's kill switch blocks them.
async fn auto_pick(app: &App, s: &settings::Settings) -> Option<vpngate::Server> {
    let cands = app.auto.lock().unwrap().candidates(&s.auto_country, s.auto_check as usize);
    let tests = cands.iter().map(|c| async move {
        let addr = c.tcp_addr()?;
        let t = std::time::Instant::now();
        tokio::time::timeout(std::time::Duration::from_secs(5), tokio::net::TcpStream::connect(addr)).await.ok()?.ok()?;
        Some(t.elapsed())
    });
    let times = futures::future::join_all(tests).await;
    let answered = times.iter().filter(|t| t.is_some()).count();
    let best = cands.iter().zip(&times).filter_map(|(c, t)| Some((t.as_ref()?, c))).min_by_key(|(t, _)| **t).map(|(_, c)| c.clone());
    if cands.len() > 1 { vpn::log("info", format!("Auto: tested {} servers, {answered} answered.", cands.len())); }
    let srv = best.or_else(|| cands.first().cloned())?;
    app.auto.lock().unwrap().use_server(&srv);
    Some(srv)
}

async fn refresh_vpngate(app: &App) {
    let client = match guarded_client(app).await { Ok(c) => c, Err(e) => return vpn::log("warn", format!("Auto: can't fetch VPN Gate's list: {e}")) };
    let mut why = Vec::new();
    for url in vpngate::LIST_URLS {
        let r = match client.get(*url).timeout(std::time::Duration::from_secs(60)).send().await { Ok(r) => r, Err(e) => { why.push(format!("{url}: {e}")); continue } };
        let code = r.status();
        let Ok(text) = r.text().await else { why.push(format!("{url}: download cut off")); continue };
        let list = vpngate::parse(&text);
        if list.is_empty() { why.push(format!("{url}: HTTP {code}, {} bytes, no usable servers", text.len())); continue; }
        let _ = write_private(&app.data_dir.join("vpngate.csv"), &text);
        vpn::log("info", format!("Auto: fetched VPN Gate's list, {} usable servers.", list.len()));
        app.auto.lock().unwrap().list = list;
        return;
    }
    vpn::log("warn", format!("Auto: couldn't fetch VPN Gate's server list; using the saved one. ({})", why.join("; ")));
}

/// gluetun's state: None = not answering; Some((status, public IP info)).
/// "running" only means gluetun's VPN loop runs (it says so while OpenVPN keeps retrying a dead server);
/// the tunnel is up once gluetun has also found a public IP through it.
async fn tunnel_state(app: &App) -> Option<(String, Option<Value>)> {
    let st = gluetun(app, reqwest::Method::GET, "/v1/vpn/status", None).await?;
    let st = st["status"].as_str().unwrap_or("unknown").to_string();
    let ip = if st == "running" { gluetun(app, reqwest::Method::GET, "/v1/publicip/ip", None).await } else { None };
    let ip = ip.filter(|v| v["public_ip"].as_str().is_some_and(|p| !p.is_empty()));
    // gluetun's public-IP lookup fails at times (its lookup services rate-limit) while the tunnel works:
    // then a connection out through the tunnel decides. shortcut: one TCP connect per check, cache it if checks get frequent.
    if st == "running" && ip.is_none() {
        let out = tokio::time::timeout(std::time::Duration::from_secs(3), tokio::net::TcpStream::connect("1.1.1.1:443")).await;
        if matches!(out, Ok(Ok(_))) { return Some((st, Some(json!({ "public_ip": "unknown" })))); }
    }
    Some((st, ip))
}

async fn tunnel_up(app: &App) -> bool {
    tunnel_state(app).await.is_some_and(|(_, ip)| ip.is_some())
}

const TUNNEL_DOWN: &str = "The VPN tunnel is not up, so nothing is downloaded. Check Settings > Connection.";

/// The only way Fafnir builds an outgoing client. With a tunnel set: only while gluetun's tunnel is up.
/// With a proxy set: every request goes through it, and a dead proxy means failed requests, never a direct one.
async fn guarded_client(app: &App) -> Result<reqwest::Client, String> {
    let s = app.settings.lock().unwrap().clone();
    if s.vpn != Tunnel::None && !tunnel_up(app).await { return Err(TUNNEL_DOWN.into()); }
    let b = reqwest::Client::builder().no_proxy().user_agent(concat!("Fafnir/", env!("CARGO_PKG_VERSION")));
    let b = match s.proxy_url() {
        Some(u) => b.proxy(reqwest::Proxy::all(u).map_err(|e| format!("bad proxy settings: {e}"))?),
        None => b, // tunnel (checked above) or direct, as the user chose
    };
    b.build().map_err(|e| e.to_string())
}

// ---------- handlers ----------

async fn status(State(app): State<Arc<App>>) -> Json<Value> {
    let s = app.settings.lock().unwrap().clone();
    let dir = s.download_path(&app.download_root);
    let g = if s.vpn != Tunnel::None { tunnel_state(&app).await } else { None };
    let ip = g.as_ref().and_then(|(_, ip)| ip.clone());
    Json(json!({
        "version": env!("CARGO_PKG_VERSION"),
        "ffmpeg": framefinder_core::ffmpeg_ok(),
        "mode": s.mode,
        "tunnel": s.vpn,
        "gluetun_ok": g.is_some(),
        "tunnel_up": ip.is_some(),
        "vpn": ip,
        "vpn_files": { "wireguard": app.vpn_dir.join("wg0.conf").exists(), "openvpn": app.vpn_dir.join("custom.ovpn").exists() },
        "hubs": { "g2": app.g2.hubs(), "g1": app.g1.hubs() },
        "shown": { "on": s.share_mode, "files": gnutella2::SHOWN.load(std::sync::atomic::Ordering::Relaxed) >> 32, "kb": gnutella2::SHOWN.load(std::sync::atomic::Ordering::Relaxed) & 0xFFFF_FFFF },
        "download_dir": dir,
        "download_dir_writable": writable(&dir).await,
    }))
}

async fn writable(dir: &std::path::Path) -> bool {
    let probe = dir.join(".fafnir-write-test");
    let ok = tokio::fs::create_dir_all(dir).await.is_ok() && tokio::fs::write(&probe, b"").await.is_ok();
    let _ = tokio::fs::remove_file(&probe).await;
    ok
}

async fn get_settings(State(app): State<Arc<App>>) -> Json<Value> {
    let mut s = app.settings.lock().unwrap().clone();
    let has_password = !s.proxy.password.is_empty();
    let has_openvpn_password = !s.openvpn_password.is_empty();
    s.proxy.password.clear(); // never sent back to the browser
    s.openvpn_password.clear();
    Json(json!({ "settings": s, "has_password": has_password, "has_openvpn_password": has_openvpn_password, "categories": settings::CATEGORIES }))
}

async fn put_settings(State(app): State<Arc<App>>, Json(mut new): Json<Settings>) -> Res {
    new.validate().map_err(bad)?;
    let tunnel_changed = {
    let mut cur = app.settings.lock().unwrap();
    if new.proxy.password.is_empty() && new.proxy.user == cur.proxy.user { new.proxy.password = cur.proxy.password.clone(); }
    if new.openvpn_password.is_empty() && new.openvpn_user == cur.openvpn_user { new.openvpn_password = cur.openvpn_password.clone(); }
    new.save(&app.data_dir).map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("can't save settings: {e}")))?;
    app.limiter.set(new.download_limit_kib);
    app.torrents.set_limit(new.download_limit_kib);
    let tunnel_changed = (&new.vpn, &new.openvpn_user, &new.openvpn_password, &new.auto_country) != (&cur.vpn, &cur.openvpn_user, &cur.openvpn_password, &cur.auto_country);
    let proxy_changed = (&new.mode, &new.proxy) != (&cur.mode, &cur.proxy);
    if proxy_changed {
        vpn::log("info", match new.proxy_url() { None => "Proxy off.".to_string(), Some(_) => format!("Proxy set: {:?} {}:{}.", new.mode, new.proxy.host.trim(), new.proxy.port) });
    }
    if new.vpn == Tunnel::None && new.mode == settings::Mode::None && (tunnel_changed || proxy_changed) {
        vpn::log("warn", "No VPN tunnel and no proxy: sites and peers see your real IP address.");
    }
    *cur = new;
    tunnel_changed
    };
    if tunnel_changed { apply_tunnel(&app).await; }
    Ok(Json(json!({ "ok": true })))
}

#[derive(Deserialize)]
struct FolderQuery { #[serde(default)] path: String }

/// Subfolders of DOWNLOAD_ROOT/path, for the folder picker.
async fn folders(State(app): State<Arc<App>>, Query(q): Query<FolderQuery>) -> Res {
    let rel = settings::safe_subdir(&q.path).ok_or_else(|| bad("not a folder inside the download root"))?;
    let mut rd = tokio::fs::read_dir(app.download_root.join(&rel)).await.map_err(|e| bad(format!("can't open folder: {e}")))?;
    let mut names = vec![];
    while let Ok(Some(e)) = rd.next_entry().await {
        if e.file_type().await.is_ok_and(|t| t.is_dir()) && !e.file_name().to_string_lossy().starts_with('.') {
            names.push(e.file_name().to_string_lossy().into_owned());
        }
    }
    names.sort_by_key(|n| n.to_lowercase());
    Ok(Json(json!({ "path": rel, "folders": names })))
}

/// Saves the provider's VPN file where gluetun reads it, then restarts the tunnel.
/// OpenVPN also needs VPN_TYPE=openvpn (and OPENVPN_USER/OPENVPN_PASSWORD) in the stack's .env, which only a restart applies.
async fn put_vpn_file(State(app): State<Arc<App>>, UrlPath(kind): UrlPath<String>, body: String) -> Res {
    let (file, ok) = match kind.as_str() {
        "wireguard" => ("wg0.conf", body.contains("[Interface]") && body.contains("[Peer]") && body.contains("PrivateKey")),
        "openvpn" => ("custom.ovpn", body.lines().any(|l| l.trim_start().starts_with("remote "))),
        _ => return Err((StatusCode::NOT_FOUND, "unknown VPN type".into())),
    };
    if !ok || body.len() > 65_536 {
        return Err(bad(format!("That doesn't look like a {kind} file from a VPN provider.")));
    }
    let body = if kind == "openvpn" { remote_ips(&body).await.map_err(bad)? } else { body };
    tokio::fs::create_dir_all(&app.vpn_dir).await.map_err(|e| bad(format!("can't write VPN folder: {e}")))?;
    let tmp = app.vpn_dir.join(format!("{file}.tmp"));
    tokio::fs::write(&tmp, &body).await.map_err(|e| bad(format!("can't write VPN file: {e}")))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt; // holds the private key
        let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600));
    }
    tokio::fs::rename(&tmp, app.vpn_dir.join(file)).await.map_err(|e| bad(format!("can't write VPN file: {e}")))?;
    vpn::log("info", format!("Saved a new {kind} file."));
    if app.settings.lock().unwrap().vpn != (if kind == "wireguard" { Tunnel::Wireguard } else { Tunnel::Openvpn }) {
        vpn::log("warn", format!("The tunnel isn't set to {kind}, so the file is kept for later."));
    } else { apply_tunnel(&app).await; }
    Ok(Json(json!({ "saved": true })))
}

/// gluetun accepts only IP addresses on `remote` lines; VPN Gate's own files use host names. Looked up now,
/// which works while the tunnel is up or there is none (the kill switch blocks DNS otherwise).
async fn remote_ips(ovpn: &str) -> Result<String, String> {
    let mut out = String::new();
    for line in ovpn.lines() {
        let mut w = line.split_whitespace();
        if let (Some("remote"), Some(host), port) = (w.next(), w.next(), w.next()) {
            if host.parse::<std::net::IpAddr>().is_err() {
                let p: u16 = port.and_then(|p| p.parse().ok()).unwrap_or(1194);
                let ip = tokio::net::lookup_host((host, p)).await.ok().and_then(|mut a| a.find(|a| a.is_ipv4()))
                    .ok_or(format!("The file names its server as {host}, but gluetun needs an IP address, and the name couldn't be looked up right now. Replace {host} on the remote line with the server's IP address and upload it again."))?;
                vpn::log("info", format!("The file's server {host} is {}; saved with that IP address, as gluetun needs.", ip.ip()));
                out.push_str(&line.replacen(host, &ip.ip().to_string(), 1)); out.push('\n');
                continue;
            }
        }
        out.push_str(line); out.push('\n');
    }
    Ok(out)
}

async fn vpngate_list(State(app): State<Arc<App>>) -> Json<Value> {
    let cc = app.settings.lock().unwrap().auto_country.clone();
    let a = app.auto.lock().unwrap();
    let mut countries: Vec<(&str, &str)> = a.list.iter().map(|s| (s.cc.as_str(), s.country.as_str())).collect();
    countries.sort(); countries.dedup();
    let top: Vec<Value> = a.list.iter().filter(|s| cc.is_empty() || s.cc.eq_ignore_ascii_case(&cc)).take(30)
        .map(|s| { let mut v = json!(s); v["failed"] = json!(a.bad.contains(&s.ip)); v }).collect();
    Json(json!({ "count": a.list.len(), "countries": countries, "servers": top, "current": a.current.as_ref().map(|(ip, _)| ip) }))
}

/// Refresh: fetch a fresh list (only possible while the tunnel is up), then test and switch.
async fn vpngate_next(State(app): State<Arc<App>>) -> Json<Value> {
    vpn::log("info", "Auto: refreshing, as asked.");
    if tunnel_state(&app).await.is_some_and(|(st, ip)| st == "running" && ip.is_some()) {
        app.auto.lock().unwrap().fetched = Some(std::time::Instant::now());
        refresh_vpngate(&app).await;
    }
    { let mut a = app.auto.lock().unwrap(); if let Some((ip, _)) = a.current.clone() { a.bad.insert(ip); } }
    apply_tunnel(&app).await;
    Json(json!({ "ok": true }))
}

async fn reconnect(State(app): State<Arc<App>>) -> Json<Value> {
    vpn::log("info", "Reconnect requested.");
    apply_tunnel(&app).await;
    Json(json!({ "ok": true }))
}

async fn list_downloads(State(app): State<Arc<App>>) -> Json<Value> {
    let hours = app.settings.lock().unwrap().forget_failed_hours;
    app.downloads.forget_failed(hours);
    Json(json!(app.downloads.list()))
}

#[derive(Deserialize)]
struct AddDownload { url: String }

/// The connection guard for one download link.
async fn via_for(app: &App, url: &reqwest::Url) -> Result<downloads::Via, (StatusCode, String)> {
    Ok(match url.scheme() {
        "http" | "https" => downloads::Via::Http(guarded_client(app).await.map_err(|e| (StatusCode::SERVICE_UNAVAILABLE, e))?),
        // FTP opens its own connections, which can't be routed through a proxy, so it is VPN-only like BitTorrent.
        "ftp" => { torrent_guard(app).await?; downloads::Via::Ftp }
        _ => return Err(bad("use an http, https or ftp link")),
    })
}

async fn add_download(State(app): State<Arc<App>>, Json(req): Json<AddDownload>) -> Res {
    let url: reqwest::Url = req.url.trim().parse().map_err(|_| bad("not a valid link"))?;
    let via = via_for(&app, &url).await?;
    let settings = app.settings.lock().unwrap().clone();
    let target = downloads::Target { incomplete: settings.incomplete_path(&app.download_root), root: app.download_root.clone(), settings, sha1: None, alts: vec![] };
    Ok(Json(json!({ "id": app.downloads.start(via, url, None, target, app.limiter.clone()) })))
}

async fn retry_download(State(app): State<Arc<App>>, UrlPath(id): UrlPath<u64>) -> Res {
    let (url, mut target) = app.downloads.retry_info(id).ok_or((StatusCode::NOT_FOUND, "nothing to retry".into()))?;
    let via = via_for(&app, &url).await?;
    target.settings.retries = app.settings.lock().unwrap().retries;
    app.downloads.retry(id, via, url, target, app.limiter.clone());
    Ok(Json(json!({ "ok": true })))
}

async fn remove_download(State(app): State<Arc<App>>, UrlPath(id): UrlPath<u64>) -> StatusCode {
    if app.downloads.remove(id) { StatusCode::NO_CONTENT } else { StatusCode::NOT_FOUND }
}

// ---------- Library ----------

/// Finished files in the download folder and the category folders, newest first.
async fn library(State(app): State<Arc<App>>) -> Res {
    let files = tokio::task::spawn_blocking(move || library_files(&app)).await.map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    Ok(Json(json!(files)))
}

/// Blocking: walks the Library folders.
fn library_files(app: &App) -> Vec<Value> {
    let s = app.settings.lock().unwrap().clone();
    let root = &app.download_root;
    let mut dirs = vec![s.download_path(root)];
    dirs.extend(s.category_dirs.values().filter_map(|d| settings::safe_subdir(d)).map(|d| root.join(d)));
    let mut out = std::collections::BTreeMap::new();
    for d in dirs { walk(root, &d, 0, &mut out); }
    let mut v: Vec<Value> = out.into_values().collect();
    v.sort_by_key(|f| std::cmp::Reverse(f["modified"].as_u64()));
    v
}

// shortcut: walks the disk on every request, capped at 5000 files 6 folders deep; index it if libraries get big.
fn walk(root: &std::path::Path, dir: &std::path::Path, depth: u32, out: &mut std::collections::BTreeMap<PathBuf, Value>) {
    let Ok(rd) = std::fs::read_dir(dir) else { return };
    for e in rd.flatten() {
        if out.len() >= 5000 { return; }
        let (path, name) = (e.path(), e.file_name().to_string_lossy().into_owned());
        let Ok(meta) = e.metadata() else { continue };
        if name.starts_with('.') { continue; }
        if meta.is_dir() { if depth < 6 { walk(root, &path, depth + 1, out); } continue; }
        if name.ends_with(".part") || !meta.is_file() { continue; }
        let rel = path.strip_prefix(root).unwrap_or(&path).to_string_lossy().replace('\\', "/");
        let modified = meta.modified().ok().and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok()).map(|d| d.as_secs());
        out.insert(path, json!({ "path": rel, "name": name, "size": meta.len(), "modified": modified, "category": settings::category(&name).unwrap_or("other") }));
    }
}

#[derive(Deserialize)]
struct FileQuery { path: String }

/// Opens a finished file in the browser (with Range, so video can seek). Only inside the download root.
async fn library_file(State(app): State<Arc<App>>, Query(q): Query<FileQuery>, req: axum::extract::Request) -> axum::response::Response {
    use axum::response::IntoResponse;
    use tower::ServiceExt;
    let Some(rel) = settings::safe_subdir(&q.path).filter(|p| !p.as_os_str().is_empty()) else { return bad("not a file inside the download root").into_response() };
    let path = app.download_root.join(rel);
    if path.extension().is_some_and(|e| e == "part") || !path.is_file() { return (StatusCode::NOT_FOUND, "no such file").into_response(); }
    tower_http::services::ServeFile::new(path).oneshot(req).await.into_response() // its error type is Infallible
}

async fn cancel_download(State(app): State<Arc<App>>, UrlPath(id): UrlPath<u64>) -> StatusCode {
    if app.downloads.cancel(id) { StatusCode::NO_CONTENT } else { StatusCode::NOT_FOUND }
}

// ---------- BitTorrent ----------

/// For connections Fafnir can't route through a proxy (BitTorrent's DHT and UDP trackers, FTP data channels):
/// they only run inside the VPN.
async fn torrent_guard(app: &App) -> Result<std::path::PathBuf, (StatusCode, String)> {
    let s = app.settings.lock().unwrap().clone();
    if s.vpn == Tunnel::None {
        if s.mode == settings::Mode::None { return Ok(s.download_path(&app.download_root)); } // direct, the user's choice
        return Err((StatusCode::SERVICE_UNAVAILABLE, "BitTorrent and FTP can't go through a proxy: pick a VPN tunnel, or None for both.".into()));
    }
    if !tunnel_up(app).await { return Err((StatusCode::SERVICE_UNAVAILABLE, TUNNEL_DOWN.into())); }
    Ok(s.download_path(&app.download_root))
}

fn limit_of(app: &App) -> u32 { app.settings.lock().unwrap().download_limit_kib }

#[derive(Deserialize)]
struct TorrentLink { link: String }

async fn add_torrent_link(State(app): State<Arc<App>>, Json(req): Json<TorrentLink>) -> Res {
    let link = req.link.trim();
    if !(link.starts_with("magnet:") || link.starts_with("http://") || link.starts_with("https://")) {
        return Err(bad("use a magnet link or an http(s) link to a .torrent file"));
    }
    let dir = torrent_guard(&app).await?;
    app.torrents.add(&app.data_dir, dir, limit_of(&app), librqbit::AddTorrent::from_url(link.to_string())).await.map(Json).map_err(bad)
}

async fn add_torrent_file(State(app): State<Arc<App>>, body: axum::body::Bytes) -> Res {
    if !body.starts_with(b"d") { return Err(bad("that isn't a .torrent file")); }
    let dir = torrent_guard(&app).await?;
    app.torrents.add(&app.data_dir, dir, limit_of(&app), librqbit::AddTorrent::from_bytes(body)).await.map(Json).map_err(bad)
}

async fn list_torrents(State(app): State<Arc<App>>) -> Json<Value> {
    Json(json!(app.torrents.list()))
}

async fn remove_torrent(State(app): State<Arc<App>>, UrlPath(id): UrlPath<usize>) -> Res {
    app.torrents.remove(id).await.map_err(bad)?;
    Ok(Json(json!({ "ok": true })))
}

// ---------- Gnutella (g1) and Gnutella2 (g2) ----------

/// Keeps Gnutella and G2 connected from the start, like Shareaza, so a search goes out at once.
/// Only while the connection guard allows traffic (tunnel up, or the proxy / direct the user chose).
async fn keep_gnutella(app: Arc<App>) {
    loop {
        let s = app.settings.lock().unwrap().clone();
        let shown = if s.share_mode { library_size(s.share_path(&app.download_root)).await } else { 0 };
        gnutella2::SHOWN.store(shown, std::sync::atomic::Ordering::Relaxed);
        if let Ok(http) = guarded_client(&app).await {
            let settings = app.settings.lock().unwrap().clone();
            let _ = tokio::join!(app.g2.maintain(&settings, &http, &app.data_dir), app.g1.maintain(&settings, &http, &app.data_dir));
        }
        tokio::time::sleep(std::time::Duration::from_secs(15)).await;
    }
}

/// Files and KB in a folder (same walk and cap as the Library page), packed as files << 32 | KB.
async fn library_size(dir: PathBuf) -> u64 {
    tokio::task::spawn_blocking(move || {
        let mut out = std::collections::BTreeMap::new();
        walk(&dir, &dir, 0, &mut out);
        let kb: u64 = out.values().filter_map(|f| f["size"].as_u64()).sum::<u64>() / 1024;
        (out.len() as u64) << 32 | kb.min(u32::MAX as u64)
    }).await.unwrap_or(0)
}

fn gnutella<'a>(app: &'a App, net: &str) -> Result<&'a gnutella2::G2, (StatusCode, String)> {
    match net { "g1" => Ok(&app.g1), "g2" => Ok(&app.g2), _ => Err((StatusCode::NOT_FOUND, "no such network".into())) }
}

#[derive(Deserialize)]
struct G2Search { q: String }

async fn g2_search(State(app): State<Arc<App>>, UrlPath(net): UrlPath<String>, Json(req): Json<G2Search>) -> Res {
    let g = gnutella(&app, &net)?;
    let q = req.q.trim();
    if q.len() < 3 { return Err(bad("search for at least 3 characters")); }
    let http = guarded_client(&app).await.map_err(|e| (StatusCode::SERVICE_UNAVAILABLE, e))?; // also the VPN check
    let settings = app.settings.lock().unwrap().clone();
    let id = g.search(&settings, &http, &app.data_dir, q).await.map_err(|e| (StatusCode::BAD_GATEWAY, e))?;
    Ok(Json(json!({ "id": id, "hubs": g.hubs() })))
}

async fn g2_results(State(app): State<Arc<App>>, UrlPath((net, id)): UrlPath<(String, String)>) -> Res {
    let g = gnutella(&app, &net)?;
    if guarded_client(&app).await.is_ok() { let s = app.settings.lock().unwrap().clone(); g.probe(&s, &id); } // only with the tunnel up
    g.results(&id).map(Json).ok_or((StatusCode::NOT_FOUND, "no such search".into()))
}

#[derive(Deserialize)]
struct G2Download { id: String, i: usize }

async fn g2_download(State(app): State<Arc<App>>, UrlPath(net): UrlPath<String>, Json(req): Json<G2Download>) -> Res {
    let hit = gnutella(&app, &net)?.hit(&req.id, req.i).ok_or_else(|| bad("no such hit"))?;
    let url = hit.download_url().ok_or_else(|| bad("This source is firewalled, and Fafnir accepts no incoming connections."))?;
    let url: reqwest::Url = url.parse().map_err(|_| bad("the source gave a bad address"))?;
    let client = guarded_client(&app).await.map_err(|e| (StatusCode::SERVICE_UNAVAILABLE, e))?;
    let settings = app.settings.lock().unwrap().clone();
    let alts = gnutella(&app, &net)?.sources(&req.id, &hit).into_iter().filter(|u| *u != url).collect();
    let target = downloads::Target { incomplete: settings.incomplete_path(&app.download_root), root: app.download_root.clone(), settings, sha1: hit.sha1, alts };
    Ok(Json(json!({ "id": app.downloads.start(downloads::Via::Http(client), url, Some(&hit.name), target, app.limiter.clone()) })))
}

#[cfg(test)]
mod tests {
    #[tokio::test]
    async fn remote_hosts_become_ips() {
        let out = super::remote_ips("dev tun\nremote localhost 1194\nremote 1.2.3.4 443\n").await.unwrap();
        assert_eq!(out, "dev tun\nremote 127.0.0.1 1194\nremote 1.2.3.4 443\n");
        assert!(super::remote_ips("remote no-such-host.invalid 1\n").await.is_err());
    }
}
