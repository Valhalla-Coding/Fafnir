//! Fafnir web server. Step 1: serves the page, a health check and the connection status.

use axum::{Json, Router, extract::State, routing::get};
use serde_json::{Value, json};
use std::{env, path::PathBuf, sync::Arc};

struct Cfg {
    data_dir: PathBuf,
    download_root: PathBuf,
    gluetun_url: String,
    gluetun_key: Option<String>,
}

fn var(k: &str, default: &str) -> String {
    env::var(k).ok().filter(|v| !v.is_empty()).unwrap_or_else(|| default.into())
}

#[tokio::main]
async fn main() {
    let cfg = Arc::new(Cfg {
        data_dir: var("DATA_DIR", "./data").into(),
        download_root: var("DOWNLOAD_ROOT", "./downloads").into(),
        gluetun_url: var("GLUETUN_URL", "http://127.0.0.1:8000"),
        gluetun_key: env::var("GLUETUN_API_KEY").ok().filter(|v| !v.is_empty()),
    });
    std::fs::create_dir_all(&cfg.data_dir).expect("DATA_DIR must be writable");
    let app = Router::new()
        .route("/", get(|| async { axum::response::Html(include_str!("../static/index.html")) }))
        .route("/healthz", get(|| async { "ok" }))
        .route("/api/status", get(status))
        .with_state(cfg);
    let addr = format!("0.0.0.0:{}", var("PORT", "8080"));
    let listener = tokio::net::TcpListener::bind(&addr).await.expect("bind");
    println!("Fafnir listening on {addr}");
    axum::serve(listener, app).await.expect("server");
}

async fn status(State(cfg): State<Arc<Cfg>>) -> Json<Value> {
    Json(json!({
        "version": env!("CARGO_PKG_VERSION"),
        "ffmpeg": framefinder_core::ffmpeg_ok(),
        "download_root": cfg.download_root,
        "download_root_writable": writable(&cfg.download_root).await,
        "vpn": vpn_ip(&cfg).await,
    }))
}

async fn writable(dir: &PathBuf) -> bool {
    let probe = dir.join(".fafnir-write-test");
    let ok = tokio::fs::write(&probe, b"").await.is_ok();
    let _ = tokio::fs::remove_file(&probe).await;
    ok
}

// Public IP as gluetun sees it; null when there is no tunnel (e.g. running locally).
async fn vpn_ip(cfg: &Cfg) -> Value {
    let mut req = reqwest::Client::new().get(format!("{}/v1/publicip/ip", cfg.gluetun_url));
    if let Some(k) = &cfg.gluetun_key { req = req.header("X-API-Key", k); }
    match req.timeout(std::time::Duration::from_secs(3)).send().await {
        Ok(r) if r.status().is_success() => serde_json::from_str(&r.text().await.unwrap_or_default()).unwrap_or(Value::Null),
        _ => Value::Null,
    }
}
