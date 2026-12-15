# dlproxy

A streaming HTTP download proxy in Go that hides upstream file URLs behind AES-256-GCM + HMAC-SHA256 expiring tokens with `Range` / `206` support.

## Docker

```bash
docker run -d \
  -p 8080:8080 \
  -e DLPROXY_SECRET=your_secret_here \
  -e DLPROXY_ADMIN_TOKEN=your_admin_token \
  -e DLPROXY_BASE_URL=https://dl.example.com \
  --name dlproxy \
  ghcr.io/rebizzz/dlproxy:latest
```

## Usage

```bash
# Start server
DLPROXY_SECRET=your_secret_here dlproxy serve --addr :8080

# Mint a signed link
DLPROXY_SECRET=your_secret_here dlproxy mint --url https://origin.example.com/file.zip --ttl 6h

# Download with aria2c
aria2c -x16 -s16 https://dl.example.com/download/<token>
```

## Environment Variables

| Variable | Required | Description |
|----------|----------|-------------|
| `DLPROXY_SECRET` | ✅ | Master secret (or use `DLPROXY_KEYS=1:old,2:new`) |
| `DLPROXY_ADDR` | ❌ | Listen address (default `:8080`) |
| `DLPROXY_ADMIN_TOKEN` | ❌ | Bearer token for `POST /api/mint` |
| `DLPROXY_BASE_URL` | ❌ | Public base URL for minted links |
| `DLPROXY_TRUSTED_PROXIES` | ❌ | Comma-separated CIDRs for `X-Forwarded-For` / `CF-Connecting-IP` |
| `DLPROXY_ALLOW_PRIVATE_UPSTREAM` | ❌ | Allow private/loopback upstream IPs (`false`) |
| `DLPROXY_MAX_CONCURRENT_PER_IP` | ❌ | Max concurrent downloads per client IP (`0` = unlimited) |
| `DLPROXY_MAX_BYTES_PER_SEC` | ❌ | Max bandwidth per client IP in bytes/sec (`0` = unlimited) |

## TODO

- [x] AES-256-GCM + HMAC-SHA256 `v1` signed download tokens
- [x] Key rotation via `DLPROXY_KEYS` and `DLPROXY_ACTIVE_KEY_ID`
- [x] Zero-buffer streaming with `Range` / `206 Partial Content` and `HEAD` support
- [x] Client IP / CIDR binding with `TrustedProxies` spoofing protection
- [x] Dial-time SSRF filtering (loopback, private, link-local, CGNAT, `0.0.0.0/8`)
- [x] Per-IP concurrent stream limiting (`DLPROXY_MAX_CONCURRENT_PER_IP`)
- [x] Prometheus `/metrics` and `/healthz` endpoints
- [x] Per-IP bandwidth throttling (`DLPROXY_MAX_BYTES_PER_SEC`)
- [x] Optional ASN binding in token claims (`--asn` / `CF-Connecting-ASN`)
- [x] One-time / max-download-count tokens (`--max-downloads`)
- [ ] Persistent Redis/SQLite store for `max_downloads` across restarts
- [ ] Built-in MaxMind/GeoLite2 ASN lookup without reverse proxy headers

## License

MIT
