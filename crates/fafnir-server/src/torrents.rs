//! BitTorrent through librqbit, built with its `disable-upload` feature: no bitfield or HAVE messages are sent,
//! and a peer that asks for a piece is disconnected. Nothing listens for incoming peers, and nothing seeds.

use librqbit::{AddTorrent, AddTorrentOptions, AddTorrentResponse, Session, SessionOptions, SessionPersistenceConfig};
use serde_json::{Value, json};
use std::{path::{Path, PathBuf}, sync::Arc};
use tokio::sync::OnceCell;

#[derive(Default)]
pub struct Torrents { session: OnceCell<Arc<Session>> }

impl Torrents {
    async fn session(&self, data_dir: &Path, default_dir: &Path) -> Result<&Arc<Session>, String> {
        self.session.get_or_try_init(|| async {
            let opts = SessionOptions {
                disable_upload: true,
                listen: None, // no incoming connections, so no port to forward and nobody to serve
                disable_local_service_discovery: true,
                ipv4_only: true, // gluetun tunnels IPv4; an IPv6 socket could leave outside it
                fastresume: true,
                persistence: Some(SessionPersistenceConfig::Json { folder: Some(data_dir.join("bittorrent")) }),
                client_name_and_version: Some(concat!("Fafnir/", env!("CARGO_PKG_VERSION")).into()),
                ..Default::default()
            };
            Session::new_with_opts(default_dir.to_path_buf(), opts).await.map_err(|e| format!("BitTorrent could not start: {e:#}"))
        }).await
    }

    /// `source` is a magnet link, an http(s) link to a .torrent, or the .torrent file itself.
    pub async fn add(&self, data_dir: &Path, dir: PathBuf, source: AddTorrent<'_>) -> Result<Value, String> {
        let s = self.session(data_dir, &dir).await?;
        let opts = AddTorrentOptions { output_folder: Some(dir.to_string_lossy().into_owned()), ..Default::default() };
        match s.add_torrent(source, Some(opts)).await.map_err(|e| format!("{e:#}"))? {
            AddTorrentResponse::Added(id, _) => Ok(json!({ "id": id })),
            AddTorrentResponse::AlreadyManaged(id, _) => Ok(json!({ "id": id, "already": true })),
            AddTorrentResponse::ListOnly(_) => Err("unexpected list-only answer".into()),
        }
    }

    pub fn list(&self) -> Vec<Value> {
        let Some(s) = self.session.get() else { return vec![] };
        s.with_torrents(|it| it.map(|(id, h)| {
            let st = h.stats();
            json!({
                "id": id,
                "name": h.name().unwrap_or_else(|| h.info_hash().as_string()),
                "size": st.total_bytes,
                "done": st.progress_bytes,
                "uploaded": st.uploaded_bytes,
                "finished": st.finished,
                "state": st.state.to_string(),
                "error": st.error,
                "mbps": st.live.as_ref().map(|l| l.download_speed.mbps),
            })
        }).collect())
    }

    /// Forgets the torrent; downloaded files stay.
    pub async fn remove(&self, id: usize) -> Result<(), String> {
        let s = self.session.get().ok_or("no torrents")?;
        s.delete(id.into(), false).await.map_err(|e| format!("{e:#}"))
    }
}
