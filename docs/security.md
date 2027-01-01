# Security

## Tokens

Format `v1.<base64url payload>.<base64url hmac>`. The payload is JSON holding the AES-GCM ciphertext of the target URL plus expiry, optional IP/ASN/quota/filename claims; the HMAC is checked before the payload is parsed. Keys are domain-separated via SHA-256, keys under 16 bytes are rejected, and expiry tolerates 30s of clock skew. Key rotation: add the new secret under a new ID, then move `DLPROXY_ACTIVE_KEY_ID`.

Download tokens are bearer credentials in the URL path, so reverse-proxy and access logs will record them. Prefer short TTLs and strip `/download/` paths from logs.

## SSRF

Only `http`/`https` targets, no userinfo in the URL. The address actually dialed is validated inside `net.Dialer.ControlContext`, blocking loopback, private, link-local, multicast, CGNAT and other reserved ranges, plus IPv4-in-IPv6 wrappers. Ports default to 80,443. Redirects are re-validated.

Caveat: with `--proxy-from-env` the dial target is the proxy, so only pre-request resolution checks apply and a DNS-rebinding window remains; use it only with a trusted egress proxy.

## Client IP

`X-Forwarded-For` is parsed only when the peer is in `--trusted-proxies` (chain read right to left); `CF-Connecting-IP`/`CF-Connecting-ASN` only for `--trusted-cdn-proxies`. Never list a shared default route.

## Quotas

`max_downloads` uses leases: a slot is reserved before dialing and committed only on a successful response, so failures and `HEAD` requests never burn quota. Range requests within `--session-ttl` of a committed download reuse its slot, so `aria2c -x16` costs one slot, not sixteen. `--usage-file` persists committed counters across restarts (token IDs only, single-process, do not share between replicas).

## Stalls and truncation

Every client write carries a deadline (default 30s): a client that opens a download and stops reading gets disconnected instead of pinning a slot forever; progressing clients are never cut off. If the upstream body is shorter than declared, or a write fails, the connection aborts so truncation can't be mistaken for a complete file.