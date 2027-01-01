# dlproxy

Streaming download proxy. Download links are signed, expiring tokens that carry the AES-256-GCM-encrypted upstream URL, so the real origin never appears in client requests or logs. Tokens can expire, bind to an IP/CIDR/ASN, and cap download count.

Requires Go 1.27.5+.

## Usage

```bash
export DLPROXY_SECRET="$(openssl rand -base64 32)"
go build ./cmd/dlproxy

./dlproxy serve --addr :8080
./dlproxy mint --url https://origin.example.com/file.zip --ttl 6h
# -> https://dl.example.com/download/<token>   (with DLPROXY_BASE_URL set)

aria2c -x16 -s16 https://dl.example.com/download/<token>
```

## Docker

```bash
docker run -d -p 8080:8080 \
  -e DLPROXY_SECRET="$(openssl rand -base64 32)" \
  -e DLPROXY_ADMIN_TOKEN=change-me \
  -e DLPROXY_BASE_URL=https://dl.example.com \
  ghcr.io/rebizzz/dlproxy:latest
```

## Build

`scripts/build.sh [version] [--all] [--upx]` -> stripped binaries in `dist/` (~7.5 MB).

## Docs

- [docs/api.md](docs/api.md) — HTTP API and CLI
- [docs/configuration.md](docs/configuration.md) — every flag and env var
- [docs/security.md](docs/security.md) — tokens, SSRF, quotas, streaming behavior