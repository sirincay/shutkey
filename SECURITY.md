# Security Policy

## Reporting a Vulnerability

If you discover a security issue in `shutkey`, please do **not** open a public issue with exploit details.
Report it privately via GitHub Security Advisories or email the maintainer directly.

## Key Security Guarantees

- **Asymmetric Ed25519 Only** — Client apps hold only the public key. Legacy symmetric HMAC fallbacks are intentionally unsupported.
- **Exact Key Match** — Heartbeats require an exact license key match in the Hub store; unknown keys always receive `HTTP 403`.
- **Fail-Closed Signed Leases** — Clients cache only Ed25519-signed short-lived leases bound to `keyHash`, `host`, and random `nonce`. Explicit Hub rejections wipe cached leases immediately.
- **Hashed Admin Passwords** — Hub hashes admin passwords with `crypto.scryptSync` + per-hash random salt and verifies using `timingSafeEqual`.
- **Webhook SSRF Guard** — Rejects non-HTTP(S) schemes and cloud metadata endpoints (`169.254.169.254`, `metadata.google.internal`).
- **Real Boundary Note** — If untrusted parties receive raw client-side server source code, they can theoretically modify it on their own host. For strict IP protection, deploy only the thin proxy shell (`examples/client-shell/`) to the client and keep business logic on your own backend.
