# Security

## Tokens

A token looks like `v1.<base64url payload>.<base64url hmac>`. The payload is JSON with the AES-GCM ciphertext of the target URL inside, plus expiry and whatever claims you set (IP, ASN, quota, filename). The HMAC gets checked first, before we even parse the payload.

Keys are stretched with SHA-256 under different prefixes so the seal and the HMAC never share material. Anything under 16 bytes is refused at startup. Expiry tolerates 30 seconds of clock skew in both directions.

To rotate keys: add the new secret to `DLPROXY_KEYS` under a fresh ID, then point `DLPROXY_ACTIVE_KEY_ID` at it. Old tokens keep verifying until they expire.

One thing to keep in mind: the token *is* the credential and it lives in the URL path, which means reverse proxies and access logs will see it. Use short TTLs and, if you can, drop `/download/` paths from your logs.

## SSRF

Targets have to be `http` or `https`, and userinfo in the URL is a no. The check happens inside `net.Dialer.ControlContext`, so we validate the IP we're actually about to connect to, not just the hostname. Loopback, private, link-local, multicast, CGNAT and the rest of the reserved ranges are blocked, including IPv4 hidden inside IPv6. Ports default to 80 and 443. Redirects get re-checked the same way.

The one hole: `--proxy-from-env` makes the dial target your egress proxy, so the connect-time check can't see the real upstream address. We still resolve and reject the target before the request and on every redirect, but the proxy resolves the host again, which leaves a narrow DNS-rebinding window. Only turn that on if you trust your egress proxy.

## Client IP

`X-Forwarded-For` only counts when the immediate peer is in `--trusted-proxies`, and the chain is read right to left. `CF-Connecting-IP` / `CF-Connecting-ASN` only count for `--trusted-cdn-proxies`. Whatever you do, don't put a shared default route in either list — anyone behind it could then spoof their IP onto a bound token.

## Quotas

`max_downloads` works with leases. A slot is reserved before we dial the origin and only committed once the response succeeds, so failed downloads and `HEAD` requests don't burn quota.

Range requests are the interesting part: within `--session-ttl` of a committed download they reuse that download's slot. That's what lets `aria2c -x16` finish a one-shot link instead of eating sixteen slots. The window is fixed when the download starts and range requests don't extend it. Resume after the window and you pay for a new slot.

`--usage-file` persists the committed counters so restarts don't reset them. The file only holds token IDs, and it's single-process — don't point two replicas at the same file.

## Stalls and truncation

Every write to the client carries a deadline (30s by default). A client that opens a download and then stops reading gets disconnected rather than sitting on a concurrency slot and an upstream connection forever. Clients that are slow but progressing refresh the deadline on each write and won't get cut.

If the origin sends less body than its `Content-Length` promised, or a write fails, we abort the connection instead of closing it politely — a truncated file that looks complete is worse than a broken one.