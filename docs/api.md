# API

## POST /api/mint

Mint a download link. You need `Authorization: Bearer $DLPROXY_ADMIN_TOKEN`; if that env var isn't set the endpoint just returns 403 and minting is off.

Body:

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

Only `url` is required. Unknown fields get rejected, so typo a field name and you'll hear about it. `ttl_seconds` has to be positive and under `DLPROXY_MAX_TTL`.

You get back:

```json
{
  "token": "v1.<payload>.<signature>",
  "url": "https://dl.example.com/download/v1.<payload>.<signature>",
  "expires_at": 1766000000
}
```

`url` only shows up when the server has a `DLPROXY_BASE_URL` configured.

## GET|HEAD /download/{token}

This is the download itself. Range requests work, so aria2c, wget -c and friends are fine. Every response gets `Content-Disposition: attachment`, `X-Content-Type-Options: nosniff` and `Cache-Control: private, no-store`.

If the origin messes up, you get a plain 502 (or 504 on timeout). We never relay the origin's URL or error body back to the client.

## GET /healthz and GET /metrics

`/healthz` is a liveness probe, `/metrics` is Prometheus text. The docker image runs `dlproxy healthcheck`, which pokes `/healthz` on whatever address you're listening on.

The metrics are `dlproxy_downloads_total`, `dlproxy_mints_total`, `dlproxy_rejections_total` (labelled by reason: `expired`, `ip_mismatch`, `asn_mismatch`, `invalid`, `limit`, `concurrency`, `ssrf`, `upstream`), `dlproxy_bytes_sent_total`, `dlproxy_stream_aborts_total`, `dlproxy_active_streams` and `dlproxy_rate_limiters`.

## CLI

`serve` and `mint` take flags. Everything has an env var equivalent, see [configuration.md](configuration.md), and the flag wins if you pass both. `mint` also takes `--ip`, `--asn`, `--max-downloads`, `--filename` and `--json` if you'd rather parse output than eyeball a URL.

Both subcommands need `DLPROXY_SECRET` or `DLPROXY_KEYS`. No key, no minting.