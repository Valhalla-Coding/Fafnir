FROM rust:1-bookworm AS build
WORKDIR /src
COPY . .
RUN cargo build --release -p fafnir-server

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ffmpeg ca-certificates \
 && rm -rf /var/lib/apt/lists/* \
 && useradd -u 1000 -m fafnir && mkdir -p /data /downloads && chown 1000:1000 /data /downloads
COPY --from=build /src/target/release/fafnir-server /usr/local/bin/fafnir-server
USER 1000
ENV DATA_DIR=/data DOWNLOAD_ROOT=/downloads PORT=8080
EXPOSE 8080
CMD ["fafnir-server"]
