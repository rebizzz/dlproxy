# API

## POST /api/mint

Requires `Authorization: Bearer $DLPROXY_ADMIN_TOKEN`; returns 403 when that variable is unset.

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

`url` is required, everything else optional. Unknown fields are rejected. `ttl_seconds` must be positive and within `DLPROXY_MAX_TTL`.

Response:

```json
{
  "token": "v1.<payload>.<signature>",
  "url": "https://dl.example.com/download/v1.<payload>.<signature>",
  "expires_at": 1766000000
}
```

## GET|HEAD /download/{token}

Streams the upstream resource with `Range`/206 support (resumable, parallel downloads work). Responses always carry `Content-Disposition: attachment`, `X-Content-Type-Options: nosniff`, and `Cache-Control: private, no-store`. Upstream errors surface as a generic 502 (504 on timeout); upstream URLs and error bodies are never relayed.

## GET /healthz, GET /metrics

Liveness probe and Prometheus exposition. The container image healthchecks via `dlproxy healthcheck`, which probes `/healthz` on the listen address.

Metrics: `dlproxy_downloads_total`, `dlproxy_mints_total`, `dlproxy_rejections_total{reason=...}` (`expired`, `ip_mismatch`, `asn_mismatch`, `invalid`, `limit`, `concurrency`, `ssrf`, `upstream`), `dlproxy_bytes_sent_total`, `dlproxy_stream_aborts_total`, `dlproxy_active_streams`, `dlproxy_rate_limiters`.

## CLI

`dlproxy serve` and `dlproxy mint` accept flags; every flag has an env equivalent (see [configuration.md](configuration.md)), flags win. `mint` additionally supports `--ip`, `--asn`, `--max-downloads`, `--filename`, `--json`.

`DLPROXY_SECRET` or `DLPROXY_KEYS` is required for both subcommands.