# Configuration

Flags take precedence over env vars.

| Environment variable | Flag | Default | Description |
|---|---|---|---|
| `DLPROXY_SECRET` | | | Master secret, at least 16 bytes. Generate with `openssl rand -base64 32`. |
| `DLPROXY_KEYS` | | | Key ring `id:secret,id:secret` for rotation; takes precedence over `DLPROXY_SECRET`. Escape literal `,` or `\` inside a secret as `\,` or `\\`. |
| `DLPROXY_ACTIVE_KEY_ID` | | `1` | Key used to seal new tokens. |
| `DLPROXY_ADDR` | `--addr` | `:8080` | Listen address. |
| `DLPROXY_BASE_URL` | `--base-url` | | Public base URL used when minting links. |
| `DLPROXY_ADMIN_TOKEN` | `--admin-token` | | Bearer token for `/api/mint`. Minting disabled when empty. |
| `DLPROXY_TTL` | `--ttl` | `24h` | Default token lifetime. |
| `DLPROXY_MAX_TTL` | `--max-ttl` | `720h` | Maximum token lifetime (hard cap 30d). |
| `DLPROXY_SESSION_TTL` | `--session-ttl` | `10m` | Window in which range requests share one download slot. |
| `DLPROXY_USAGE_FILE` | `--usage-file` | | File persisting `max_downloads` counters across restarts. In-memory when empty. |
| `DLPROXY_ALLOWED_PORTS` | `--allowed-ports` | `80,443` | Upstream ports allowed while SSRF protection is active. |
| `DLPROXY_ALLOW_PRIVATE_UPSTREAM` | `--allow-private-upstream` | `false` | Allow loopback/private/reserved upstream addresses. |
| `DLPROXY_TRUSTED_PROXIES` | `--trusted-proxies` | | CIDRs allowed to supply `X-Forwarded-For`. |
| `DLPROXY_TRUSTED_CDN_PROXIES` | `--trusted-cdn-proxies` | | CIDRs allowed to supply `CF-Connecting-IP` / `CF-Connecting-ASN`. |
| `DLPROXY_PROXY_FROM_ENV` | `--proxy-from-env` | `false` | Use `HTTP_PROXY`/`HTTPS_PROXY` for upstream requests. |
| `DLPROXY_MAX_CONCURRENT_PER_IP` | `--max-concurrent-per-ip` | `16` | Concurrent downloads per IPv4 address or IPv6 /64. `0` disables. |
| `DLPROXY_MAX_GLOBAL_CONCURRENT` | `--max-global-concurrent` | `512` | Concurrent downloads overall. `0` disables. |
| `DLPROXY_MAX_BYTES_PER_SEC` | `--max-bytes-per-sec` | `0` | Per-client bandwidth limit, bytes/sec. `0` unlimited. |
| `DLPROXY_REQUEST_TIMEOUT` | `--request-timeout` | `0` | Total upstream request deadline. `0` unlimited. |
| `DLPROXY_WRITE_STALL_TIMEOUT` | `--write-stall-timeout` | `30s` | Abort a stream whose client stops reading for this long. |
| `DLPROXY_DIAL_TIMEOUT` | `--dial-timeout` | `10s` | Upstream dial timeout. |
| `DLPROXY_LOG_LEVEL` | `--log-level` | `info` | `debug`, `info`, `warn`, `error`. |