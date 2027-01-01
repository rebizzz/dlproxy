# dlproxy

A streaming HTTP download proxy. Upstream URLs are encrypted inside expiring, signed tokens, so clients only ever see a capability URL. Requires Go 1.27.5 or newer.

- AES-256-GCM encrypted target URL, HMAC-SHA256 authenticated token
- Streaming `GET` / `HEAD` with byte-transparent `Range` and `206` responses
- Connect-time SSRF protection with port allowlisting
- Per-client and global concurrency limits, optional per-client bandwidth limit
- Client IP/CIDR and ASN binding, one-time download quotas (optionally persisted)
- Prometheus metrics, structured logs, graceful shutdown

## Quick start

```bash
export DLPROXY_SECRET="$(openssl rand -base64 32)"
go build ./cmd/dlproxy

./dlproxy serve --addr :8080
./dlproxy mint --url https://origin.example.com/file.zip --ttl 6h
```

The mint command prints a capability URL when `DLPROXY_BASE_URL` is set, otherwise the raw token. Append it to `/download/`:

```bash
aria2c -x16 -s16 https://dl.example.com/download/<token>
```

## Docker

```bash
docker run -d \
  -p 8080:8080 \
  -e DLPROXY_SECRET="$(openssl rand -base64 32)" \
  -e DLPROXY_ADMIN_TOKEN=change-me \
  -e DLPROXY_BASE_URL=https://dl.example.com \
  --name dlproxy \
  ghcr.io/rebizzz/dlproxy:latest
```

## Building

`scripts/build.sh` produces size-optimised binaries in `dist/`:

```bash
./scripts/build.sh                 # current platform, version "dev"
./scripts/build.sh 1.2.3 --all     # version-tagged, linux/amd64 + linux/arm64 + darwin/arm64 + windows/amd64
./scripts/build.sh --upx           # additionally pack with UPX (~3 MB instead of ~7.5 MB)
```

Binaries are built with `-trimpath -ldflags "-s -w"` (~7.5 MB). `--upx` compresses to ~3 MB with `upx --best`, but packed downloaders can trigger antivirus false positives, so published release assets are left unpacked.

## HTTP API

### `POST /api/mint`

Requires `Authorization: Bearer $DLPROXY_ADMIN_TOKEN`. Returns `403` when `DLPROXY_ADMIN_TOKEN` is unset.

```json
{
  "url": "https://origin.example.com/file.zip",
  "filename": "file.zip",
  "client_ip": "203.0.113.0/24",
  "asn": 64500,
  "max_downloads": 1,
  "ttl_seconds": 3600
}
```

`url` is required. All other fields are optional. Unknown fields are rejected. `ttl_seconds` must be positive and no larger than `DLPROXY_MAX_TTL`.

Response:

```json
{
  "token": "v1.<payload>.<signature>",
  "url": "https://dl.example.com/download/v1.<payload>.<signature>",
  "expires_at": 1766000000
}
```

### `GET|HEAD /download/{token}`

Streams the upstream resource. The response always carries `Content-Disposition: attachment`, `X-Content-Type-Options: nosniff`, and `Cache-Control: private, no-store`. Upstream failures are reported as a generic `502` (`504` on timeout); upstream URLs and bodies are never relayed.

### `GET /healthz`, `GET /metrics`

Liveness probe and Prometheus text exposition. The container image uses `dlproxy healthcheck`, which probes `/healthz` on the configured listen address.

## Configuration

Flags take precedence over environment variables. `DLPROXY_SECRET` and `DLPROXY_KEYS` are required for both `serve` and `mint`.

| Environment variable | Flag | Default | Description |
|---|---|---|---|
| `DLPROXY_SECRET` | | | Master secret, at least 16 bytes. Use `openssl rand -base64 32`. |
| `DLPROXY_KEYS` | | | Key ring as `id:secret,id:secret` for rotation. Takes precedence over `DLPROXY_SECRET`. Escape a literal comma or backslash inside a secret as `\,` or `\\`. |
| `DLPROXY_ACTIVE_KEY_ID` | | `1` | Key used to seal new tokens. |
| `DLPROXY_ADDR` | `--addr` | `:8080` | Listen address. |
| `DLPROXY_BASE_URL` | `--base-url` | | Public base URL used when minting links. |
| `DLPROXY_ADMIN_TOKEN` | `--admin-token` | | Bearer token for `/api/mint`. Minting is disabled when empty. |
| `DLPROXY_TTL` | `--ttl` | `24h` | Default token lifetime. |
| `DLPROXY_MAX_TTL` | `--max-ttl` | `720h` | Upper bound for token lifetime. |
| `DLPROXY_SESSION_TTL` | `--session-ttl` | `10m` | Window in which range requests share a download slot. |
| `DLPROXY_USAGE_FILE` | `--usage-file` | | File used to persist `max_downloads` counters across restarts. In-memory when empty. |
| `DLPROXY_ALLOWED_PORTS` | `--allowed-ports` | `80,443` | Upstream ports permitted when SSRF protection is active. |
| `DLPROXY_ALLOW_PRIVATE_UPSTREAM` | `--allow-private-upstream` | `false` | Allow loopback, private and reserved upstream addresses. |
| `DLPROXY_TRUSTED_PROXIES` | `--trusted-proxies` | | CIDRs allowed to supply `X-Forwarded-For`. |
| `DLPROXY_TRUSTED_CDN_PROXIES` | `--trusted-cdn-proxies` | | CIDRs allowed to supply `CF-Connecting-IP` and `CF-Connecting-ASN`. |
| `DLPROXY_PROXY_FROM_ENV` | `--proxy-from-env` | `false` | Honor `HTTP_PROXY` / `HTTPS_PROXY` for upstream requests. |
| `DLPROXY_MAX_CONCURRENT_PER_IP` | `--max-concurrent-per-ip` | `16` | Concurrent downloads per IPv4 address or IPv6 /64. `0` disables the limit. |
| `DLPROXY_MAX_GLOBAL_CONCURRENT` | `--max-global-concurrent` | `512` | Concurrent downloads overall. `0` disables the limit. |
| `DLPROXY_MAX_BYTES_PER_SEC` | `--max-bytes-per-sec` | `0` | Per-client bandwidth limit in bytes/sec. `0` is unlimited. |
| `DLPROXY_REQUEST_TIMEOUT` | `--request-timeout` | `0` | Total upstream request deadline. `0` is unlimited. |
| `DLPROXY_WRITE_STALL_TIMEOUT` | `--write-stall-timeout` | `30s` | Max time a stalled client write may block before the stream aborts. `<=0` selects the default. |
| `DLPROXY_DIAL_TIMEOUT` | `--dial-timeout` | `10s` | Upstream dial timeout. |
| `DLPROXY_LOG_LEVEL` | `--log-level` | `info` | `debug`, `info`, `warn` or `error`. |

## Security model

**Tokens.** `v1.<base64url(payload)>.<base64url(hmac)>`. The payload is JSON containing the AES-GCM ciphertext of the target URL, expiry, optional IP prefix, ASN, filename and quota. The HMAC is verified before the payload is decoded. Key derivation uses SHA-256 with distinct domain-separation prefixes; keys shorter than 16 bytes are rejected. Clock skew tolerance is 30 seconds on both issuance and expiry. Rotating a key only requires adding it under a new ID and moving `DLPROXY_ACTIVE_KEY_ID`.

**SSRF.** The target scheme must be `http` or `https`, and the userinfo component is rejected. Address checks run inside `net.Dialer.ControlContext`, so the IP actually being connected to is validated. Loopback, private, link-local, multicast, unspecified, CGNAT, benchmarking, documentation, NAT64, 6to4, Teredo and embedded IPv4-in-IPv6 forms are blocked. Ports default to `80,443`. Redirects are re-validated. With `--proxy-from-env` the dial target is the proxy, so connect-time checks cannot see the upstream address. Targets are still resolved and rejected before each request and on every redirect, but the proxy resolves the host again, which leaves a narrow DNS-rebinding window. Only enable this with a trusted egress proxy.

**Client identity.** `X-Forwarded-For` is honored only when the immediate peer is in `--trusted-proxies`, and the chain is read right to left. `CF-Connecting-IP` and `CF-Connecting-ASN` are honored only when the peer is in `--trusted-cdn-proxies`; a peer that is only in the CDN list does not get `X-Forwarded-For` parsed. Do not put a shared default route in either list.

**Quotas.** `max_downloads` is enforced with leases: a slot is reserved before the upstream request and committed only after a successful response. Failed or aborted requests release the slot, and `HEAD` requests never consume one. Range requests share the slot of the last committed download for `--session-ttl`, so parallel `aria2c -x16` downloads do not consume 16 slots. The window is fixed at the start of that download and is not extended by range requests. Set `--usage-file` to persist committed counters across restarts.

**Streaming.** Responses are streamed with a pooled buffer. Every write carries a deadline (`--write-stall-timeout`, default 30s), so a client that opens a download and stops reading is disconnected instead of pinning a concurrency slot and upstream connection indefinitely; slow-but-progressing clients refresh the deadline on each write and are never cut off. If the upstream body is shorter than its declared length, or a write fails, the connection is aborted so clients cannot mistake truncation for a complete file. `416` responses keep the upstream `Content-Range` header but replace the upstream body with a fixed message.

## Operational notes

- Without `--usage-file`, `max_downloads` counters are in memory and reset on restart. With it, counters are written atomically after each committed download and expired entries are dropped on load. The file contains token IDs only, not token contents, and must not be shared between replicas.
- Range requests share a slot only for `--session-ttl` after the counted download starts. Resuming later consumes another slot.
- Download tokens are bearer credentials in the URL path; reverse proxies and access logs will record them. Prefer short TTLs and restrict `/download/` logging where possible.
- Metrics include request counts, per-reason rejections, bytes sent, aborted streams, active streams and live rate-limiter entries. Rejections are labelled `expired`, `ip_mismatch`, `asn_mismatch`, `invalid`, `limit`, `concurrency`, `ssrf` and `upstream`.

## Known limitations

- `--proxy-from-env` reduces DNS-rebinding protection because the proxy resolves the target again.
- Within `--session-ttl` of a counted download, range requests share its slot and can be repeated. This is the cost of supporting parallel resumable downloads.
- A usage file is owned by a single process; the in-memory store is the only supported mode for multi-replica deployments.

## Packages

| Package | Responsibility |
|---|---|
| `cmd/dlproxy` | CLI, flags/env parsing, HTTP server lifecycle. |
| `internal/token` | Token format, AEAD, HMAC, key ring, claim validation. |
| `internal/proxy` | Upstream client, SSRF policy, streaming, limiters. |
| `internal/server` | Routing, mint API, quotas, metrics, trusted client IP. |
| `internal/clientip` | Client IP resolution through trusted proxies. |

## License

MIT
