# Fafnir

A download-only file-sharing client, rebuilt from the ideas of Shareaza. It never uploads or shares anything,
routes all traffic through a VPN or proxy, and sorts finished videos with FrameFinder's image matching.
It runs as a Docker Compose stack with a web interface.

Status: step 1 of 4. The web page shows the connection, the download folder and ffmpeg status. Networks come in step 2.
The plan: https://claude.ai/artifact/X9nbKDdRWhqpXHZjbXuJyo

## Layout

- `crates/framefinder-core`: FrameFinder's matching code (from the framefinder repo), as a library.
- `crates/fafnir-server`: the web server.
- `compose.yaml`: gluetun (the VPN) plus Fafnir, which shares gluetun's network so it has no way out without the tunnel.

## Run locally

```bash
cargo test --workspace          # needs ffmpeg for the ignored end-to-end tests only
cargo run -p fafnir-server      # http://localhost:8080, no VPN
```

With the VPN: copy `.env.example` to `.env`, fill it in, put your provider's WireGuard file at `data/vpn/wg0.conf`,
then `mkdir -p data/fafnir downloads` (so Docker does not create them as root) and `docker compose up -d`.

## Settings (environment)

| Name | Default | What |
|---|---|---|
| `GLUETUN_API_KEY` | (required in compose) | Shared key between Fafnir and gluetun's control server |
| `DOWNLOAD_ROOT_HOST` | `./downloads` | Host folder mounted at `/downloads` |
| `FAFNIR_PORT` | `8080` | Host port for the web page |
| `DATA_DIR` | `./data` (`/data` in the image) | Fafnir's settings |
| `DOWNLOAD_ROOT` | `./downloads` (`/downloads` in the image) | Where downloads go, inside the container |

## On Huginn

gluetun needs `NET_ADMIN` and `/dev/net/tun`, so the add has to be confirmed. Downloads go to a NAS folder
under `/mnt/`, set with `DOWNLOAD_ROOT_HOST`.

## License

GPL-2.0-or-later, because the network code is ported from Shareaza.
