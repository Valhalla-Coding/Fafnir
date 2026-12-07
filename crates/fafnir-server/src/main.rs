//! Fafnir web server: settings, connection guard and HTTP(S) downloads.

mod downloads;
mod gnutella2;
mod net;
mod settings;
mod torrents;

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
        data_dir,
        download_root: var("DOWNLOAD_ROOT", "./downloads").into(),
        vpn_dir: var("VPN_DIR", "./data/vpn").into(),
        gluetun_url: var("GLUETUN_URL", "http://127.0.0.1:8000"),
        gluetun_key: env::var("GLUETUN_API_KEY").ok().filter(|v| !v.is_empty()),
        downloads: Arc::default(),
        limiter: Arc::default(),
        torrents: Default::default(),
        g2: Default::default(),
        g1: gnutella2::G2::g1(),
    });
    app.limiter.set(app.settings.lock().unwrap().download_limit_kib);
    let router = Router::new()
        .route("/", get(|| async { axum::response::Html(include_str!("../static/index.html")) }))
        .route("/healthz", get(|| async { "ok" }))
        .route("/api/status", get(status))
        .route("/api/settings", get(get_settings).put(put_settings))
        .route("/api/folders", get(folders))
        .route("/api/vpn/{kind}", put(put_vpn_file))
        .route("/api/vpn/reconnect", post(reconnect))
        .route("/api/downloads", get(list_downloads).post(add_download))
        .route("/api/downloads/{id}/cancel", post(cancel_download))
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

async fn tunnel_up(app: &App) -> bool {
    gluetun(app, reqwest::Method::GET, "/v1/vpn/status", None).await
        .is_some_and(|v| v["status"] == "running")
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
        None if s.vpn != Tunnel::None => b,
        None => return Err("Pick a VPN tunnel or a proxy in Settings > Connection.".into()),
    };
    b.build().map_err(|e| e.to_string())
}

// ---------- handlers ----------

async fn status(State(app): State<Arc<App>>) -> Json<Value> {
    let s = app.settings.lock().unwrap().clone();
    let dir = s.download_path(&app.download_root);
    let ip = if s.vpn != Tunnel::None { gluetun(&app, reqwest::Method::GET, "/v1/publicip/ip", None).await } else { None };
    Json(json!({
        "version": env!("CARGO_PKG_VERSION"),
        "ffmpeg": framefinder_core::ffmpeg_ok(),
        "mode": s.mode,
        "tunnel": s.vpn,
        "tunnel_up": s.vpn != Tunnel::None && tunnel_up(&app).await,
        "vpn": ip,
        "vpn_files": { "wireguard": app.vpn_dir.join("wg0.conf").exists(), "openvpn": app.vpn_dir.join("custom.ovpn").exists() },
        "hubs": { "g2": app.g2.hub(), "g1": app.g1.hub() },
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
    s.proxy.password.clear(); // never sent back to the browser
    Json(json!({ "settings": s, "has_password": has_password, "categories": settings::CATEGORIES }))
}

async fn put_settings(State(app): State<Arc<App>>, Json(mut new): Json<Settings>) -> Res {
    new.validate().map_err(bad)?;
    let mut cur = app.settings.lock().unwrap();
    if new.proxy.password.is_empty() && new.proxy.user == cur.proxy.user { new.proxy.password = cur.proxy.password.clone(); }
    new.save(&app.data_dir).map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("can't save settings: {e}")))?;
    app.limiter.set(new.download_limit_kib);
    app.torrents.set_limit(new.download_limit_kib);
    *cur = new;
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
    tokio::fs::create_dir_all(&app.vpn_dir).await.map_err(|e| bad(format!("can't write VPN folder: {e}")))?;
    let tmp = app.vpn_dir.join(format!("{file}.tmp"));
    tokio::fs::write(&tmp, &body).await.map_err(|e| bad(format!("can't write VPN file: {e}")))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt; // holds the private key
        let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600));
    }
    tokio::fs::rename(&tmp, app.vpn_dir.join(file)).await.map_err(|e| bad(format!("can't write VPN file: {e}")))?;
    Ok(Json(json!({ "saved": true, "restarted": restart_tunnel(&app).await })))
}

async fn restart_tunnel(app: &App) -> bool {
    let put = |st: &str| gluetun(app, reqwest::Method::PUT, "/v1/vpn/status", Some(json!({ "status": st })));
    put("stopped").await.is_some() && put("running").await.is_some()
}

async fn reconnect(State(app): State<Arc<App>>) -> Res {
    if restart_tunnel(&app).await { Ok(Json(json!({ "ok": true }))) } else { Err((StatusCode::BAD_GATEWAY, "gluetun didn't answer; is its control server running?".into())) }
}

async fn list_downloads(State(app): State<Arc<App>>) -> Json<Value> {
    Json(json!(app.downloads.list()))
}

#[derive(Deserialize)]
struct AddDownload { url: String }

async fn add_download(State(app): State<Arc<App>>, Json(req): Json<AddDownload>) -> Res {
    let url: reqwest::Url = req.url.trim().parse().map_err(|_| bad("not a valid link"))?;
    let via = match url.scheme() {
        "http" | "https" => downloads::Via::Http(guarded_client(&app).await.map_err(|e| (StatusCode::SERVICE_UNAVAILABLE, e))?),
        // FTP opens its own connections, which can't be routed through a proxy, so it is VPN-only like BitTorrent.
        "ftp" => { torrent_guard(&app).await?; downloads::Via::Ftp }
        _ => return Err(bad("use an http, https or ftp link")),
    };
    let settings = app.settings.lock().unwrap().clone();
    let target = downloads::Target { incomplete: settings.incomplete_path(&app.download_root), root: app.download_root.clone(), settings, sha1: None };
    Ok(Json(json!({ "id": app.downloads.start(via, url, None, target, app.limiter.clone()) })))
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
        return Err((StatusCode::SERVICE_UNAVAILABLE, "BitTorrent and FTP need the VPN tunnel: they can't go through a proxy.".into()));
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
    let id = g.search(&settings, &http, q).await.map_err(|e| (StatusCode::BAD_GATEWAY, e))?;
    Ok(Json(json!({ "id": id, "hub": g.hub() })))
}

async fn g2_results(State(app): State<Arc<App>>, UrlPath((net, id)): UrlPath<(String, String)>) -> Res {
    gnutella(&app, &net)?.results(&id).map(Json).ok_or((StatusCode::NOT_FOUND, "no such search".into()))
}

#[derive(Deserialize)]
struct G2Download { id: String, i: usize }

async fn g2_download(State(app): State<Arc<App>>, UrlPath(net): UrlPath<String>, Json(req): Json<G2Download>) -> Res {
    let hit = gnutella(&app, &net)?.hit(&req.id, req.i).ok_or_else(|| bad("no such hit"))?;
    let url = hit.download_url().ok_or_else(|| bad("This source is firewalled, and Fafnir accepts no incoming connections."))?;
    let url: reqwest::Url = url.parse().map_err(|_| bad("the source gave a bad address"))?;
    let client = guarded_client(&app).await.map_err(|e| (StatusCode::SERVICE_UNAVAILABLE, e))?;
    let settings = app.settings.lock().unwrap().clone();
    let target = downloads::Target { incomplete: settings.incomplete_path(&app.download_root), root: app.download_root.clone(), settings, sha1: hit.sha1 };
    Ok(Json(json!({ "id": app.downloads.start(downloads::Via::Http(client), url, Some(&hit.name), target, app.limiter.clone()) })))
}
