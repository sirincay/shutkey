# Security Policy

## Reporting a Vulnerability

If you discover a security issue in `shutkey`, please do **not** open a public issue with exploit details.
Report it privately via GitHub Security Advisories or contact the maintainer directly.

## Key Security Guarantees

- **Asymmetric Ed25519 Only** — Client apps embed only the 64-hex public key. Legacy symmetric HMAC fallbacks are rejected.
- **Exact Key Match** — Heartbeats require an exact license key match in the Hub store; unknown keys always receive `HTTP 403`.
- **Fail-Closed Signed Leases** — Clients cache only Ed25519-signed short-lived leases bound to `keyHash`, `host`, and random `nonce`. Explicit Hub rejections wipe cached leases immediately.
- **Hashed Admin Passwords & No Weak Production Default** — Uses `crypto.scryptSync` + random salt + `timingSafeEqual`. In `NODE_ENV=production`, the Hub refuses to boot without an explicit `HUB_ADMIN_PASSWORD` (`>= 8` chars).
- **Proxy-Safe Rate Limiting & IP Trust** — `X-Forwarded-For` is ignored unless `HUB_TRUST_PROXY=1`. Login (3 tries → 15m lock), heartbeat, and `/api/alert` enforce bounded in-memory limits.
- **Strict Webhook SSRF Guard** — Blocks non-HTTP(S) schemes, embedded credentials, `localhost`, loopback, link-local/metadata (`169.254.169.254`, `metadata.google.internal`), RFC1918 private subnets, CGNAT (`100.64/10`), IPv6 private/link-local ranges, and hex/decimal IP obfuscations.
- **CSRF & Browser Hardening** — `HttpOnly`, `SameSite=Lax`, `Secure` (production) session cookies, same-origin check on mutating `/api/admin/*` requests, `Content-Security-Policy`, `X-Frame-Options: DENY`, and `Referrer-Policy: no-referrer`.
- **Audit Log & Permanent Revoke** — Tracks admin login, create, update, toggle, revoke, extend, delete, and password change events. `REVOKED` licenses cannot be accidentally re-enabled.
- **Real Boundary Note** — If untrusted parties receive raw client-side server source code, they can modify it on their own host. For strict IP protection, deploy only the thin proxy shell (`examples/client-shell/`) to the client and keep business logic on your own backend.
