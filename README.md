# dlproxy

A small Go HTTP download proxy that hides upstream storage URLs behind encrypted, signed, expiring tokens. Built for streaming large files with `Range` / `206 Partial Content` support (so tools like `aria2c -x16 -s16` and `curl -C -` work properly) without buffering files in memory.

## Why

If you serve files from object storage, a private NAS, or an internal origin, you often don't want to expose the origin URL directly or give out static links that get shared around. `dlproxy` seals the target URL inside an AES-256-GCM + HMAC-SHA256 token (`v1.<payload>.<sig>`), checks expiry and optional IP/CIDR binding, and streams the bytes straight through.

## Quick start

Run the server:

```sh
export DLPROXY_SECRET="change-this-to-a-long-random-string"
export DLPROXY_ADMIN_TOKEN="admin-secret"
export DLPROXY_BASE_URL="https://dl.example.com"

go run ./cmd/dlproxy serve --addr :8080
```

Mint a link from the CLI:

```sh
DLPROXY_SECRET="change-this-to-a-long-random-string" \
DLPROXY_BASE_URL="https://dl.example.com" \
  go run ./cmd/dlproxy mint \
    --url "https://origin.example.com/archive.zip" \
    --filename "archive.zip" \
    --ip "203.0.113.0/24" \
    --ttl 6h
```

Or via HTTP:

```sh
curl -sS -X POST https://dl.example.com/api/mint \
  -H "Authorization: Bearer admin-secret" \
  -H "Content-Type: application/json" \
  -d '{"url":"https://origin.example.com/archive.zip","filename":"archive.zip","ttl_seconds":3600}'
```

Then download with `curl` or `aria2c`:

```sh
aria2c -x16 -s16 "https://dl.example.com/download/v1...."
```

## Docker

```sh
docker build -t dlproxy .
docker run -d --name dlproxy \
  -p 8080:8080 \
  -e DLPROXY_SECRET="change-this-to-a-long-random-string" \
  -e DLPROXY_ADMIN_TOKEN="admin-secret" \
  -e DLPROXY_BASE_URL="https://dl.example.com" \
  dlproxy
```

## Configuration

| Env var | Flag | Default | Notes |
| --- | --- | --- | --- |
| `DLPROXY_ADDR` | `--addr` | `:8080` | Listen address |
| `DLPROXY_SECRET` | — | — | Signing/encryption secret (required unless `DLPROXY_KEYS` is set) |
| `DLPROXY_KEYS` | — | — | Comma-separated `id:secret` pairs for key rotation (e.g. `1:old,2:new`) |
| `DLPROXY_ACTIVE_KEY_ID` | — | `1` | Key ID used when minting new tokens |
| `DLPROXY_ADMIN_TOKEN` | `--admin-token` | `""` | Bearer token for `POST /api/mint` (disabled if empty) |
| `DLPROXY_BASE_URL` | `--base-url` | `""` | Public URL prefix returned by `mint` |
| `DLPROXY_TRUSTED_PROXIES` | `--trusted-proxies` | `""` | Comma-separated CIDRs allowed to supply `CF-Connecting-IP` / `X-Forwarded-For` |
| `DLPROXY_ALLOW_PRIVATE_UPSTREAM` | `--allow-private-upstream` | `false` | Allow loopback/private upstream IPs (blocked by default for SSRF safety) |

## Endpoints

- `GET /download/{token}` / `HEAD /download/{token}` — verify token and stream upstream file
- `POST /api/mint` — mint a signed download link (requires `DLPROXY_ADMIN_TOKEN`)
- `GET /healthz` — health check (`200 ok`)
- `GET /metrics` — Prometheus text metrics (`dlproxy_requests_total`, `dlproxy_errors_total`, `dlproxy_bytes_sent_total`, `dlproxy_active_streams`)

## Tests

```sh
CGO_ENABLED=0 go test -v ./...
```

## License

MIT
