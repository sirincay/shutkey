<div align="center">

<img src="./assets/banner.svg" alt="Shut Key banner" width="100%" />

<br /><br />

<img src="https://img.shields.io/badge/Node.js-%E2%89%A520-111113?style=for-the-badge&logo=nodedotjs&logoColor=10b981&labelColor=09090b" alt="Node.js >= 20" />
<img src="https://img.shields.io/badge/Dependencies-0-111113?style=for-the-badge&labelColor=09090b&color=10b981" alt="Zero Dependencies" />
<img src="https://img.shields.io/badge/Crypto-Ed25519-111113?style=for-the-badge&labelColor=09090b&color=52525b" alt="Ed25519" />
<img src="https://img.shields.io/badge/Docker-Ready-111113?style=for-the-badge&logo=docker&logoColor=2496ed&labelColor=09090b" alt="Docker Ready" />
<img src="https://img.shields.io/badge/License-MIT-111113?style=for-the-badge&labelColor=09090b&color=52525b" alt="MIT License" />

<p>
  <strong>English</strong> &nbsp;·&nbsp; <a href="./README.az.md">Azərbaycanca</a>
</p>

<p>
  Lightweight, zero-dependency, self-hosted software licensing server.<br />
  Built on asymmetric <strong>Ed25519 signatures</strong>, short-lived <strong>signed leases</strong>, adaptive heartbeats, per-license webhooks, and Telegram alerts.
</p>

</div>

---

## Architecture

<p align="center">
  <img src="./assets/architecture.svg" alt="Shut Key architecture flow" width="100%" />
</p>

## Core Capabilities

| | Feature | Details |
| :-: | :--- | :--- |
| <img src="./assets/icon-ed25519.svg" width="24" alt="" /> | **Asymmetric Ed25519 Only** | Clients embed only the 64-hex public key. Private keys stay exclusively on your Hub. Legacy symmetric HMAC fallbacks are rejected. |
| <img src="./assets/icon-lease.svg" width="24" alt="" /> | **Fail-Closed Signed Leases** | Every heartbeat returns a 6-hour Ed25519-signed lease bound to `keyHash`, `host`, and random `nonce`. Explicit Hub rejections wipe cached leases immediately. |
| <img src="./assets/icon-killswitch.svg" width="24" alt="" /> | **Adaptive Kill-Switch** | Polls every **2 min** while active and accelerates to **15 sec** while locked so reactivated clients recover almost instantly. |
| <img src="./assets/icon-alert.svg" width="24" alt="" /> | **Telegram & Webhooks** | Sends HTML-escaped Telegram alerts with 10-minute cooldowns, global rate limit (`HUB_MAX_ALERTS_PER_MIN`), and SSRF-safe per-license webhook events. |

### Additional Highlights
- **Zero runtime dependencies** — uses pure built-in Node.js (`node:http`, `node:crypto`, `node:net`, `node:fs`, `node:test`).
- **Hardened Admin Dashboard** — matte-dark UI with stats cards, live search/filters, collapsible create drawer, inline host/webhook editor, permanent `REVOKE`, `Loq` audit modal, in-app password rotation, `scrypt` hashed passwords, `HttpOnly` sessions, and 3-attempt login lockout (15 min).
- **Proxy-Safe & CSRF-Hardened** — `X-Forwarded-For` ignored unless `HUB_TRUST_PROXY=1`, strict `Origin` checks on mutating admin routes, `Content-Security-Policy`, and bounded in-memory rate-limit maps.
- **No Weak Production Default** — refuses to start in `NODE_ENV=production` without an explicit `HUB_ADMIN_PASSWORD` (`>= 8` chars).
- **Container Ready** — ships with `Dockerfile` + `/api/health` healthcheck and `docker-compose.yml`.

---

## Quick Start

### Option 1: Node.js (`>= 20`)

```bash
cp .env.example .env
# Set a strong HUB_ADMIN_PASSWORD in .env (optional: Telegram bot token + chat id)

npm run hub
```

Open **`http://127.0.0.1:4100`**, sign in, copy your **Public Key**, and issue your first license.

### Option 2: Docker Compose

```bash
cp .env.example .env
docker compose up -d
```

Data and master Ed25519 keys persist cleanly inside `./data` (mounted to `/data`).

---

## Integrate into Your App (SDK)

```js
import express from "express";
import { createLicenseGuard } from "./packages/sdk/index.js";

const app = express();

const guard = createLicenseGuard({
  publicKeyHex: process.env.HUB_PUBLIC_KEY_HEX,
  hubUrl: process.env.HUB_URL,            // e.g. https://license.yourdomain.com
  licenseKey: process.env.LICENSE_KEY,    // LIC.<payload>.<sig128>
  host: process.env.CLIENT_DOMAIN,        // e.g. client-site.com
  brand: "Your Brand",
  contactUrl: "https://t.me/yourusername",
  contactLabel: "Contact Owner",
  websiteUrl: "https://yourdomain.com",
});

// Verify immediately on boot (fail-closed)
await guard.checkNow();
// Poll every 2m while active, every 15s while locked
guard.startHeartbeatLoop();

// Mount FIRST so locked requests return HTTP 503 (HTML for pages, JSON for /api/*)
app.use(guard.expressMiddleware());
```

---

## CLI Reference

```bash
# Generate a new Ed25519 keypair
node packages/cli/cli.js keygen

# Issue a signed license key (-1 = lifetime 2099-12-31)
node packages/cli/cli.js issue \
  --private <pkcs8_hex> \
  --domain example.com \
  --hosts www.example.com,api.example.com \
  --client "Acme Inc" \
  --tier PRO \
  --days 30

# Verify a key offline using only the public key
node packages/cli/cli.js verify --public <pub_hex> --key LIC....

# Inspect decoded payload without verifying
node packages/cli/cli.js inspect LIC....
```

---

## Thin Proxy Shell (IP Protection Pattern)

For maximum protection of proprietary business logic, **never ship your core server code** to untrusted hosts. Run your backend on your own server and give clients only `examples/client-shell/server.js`, which enforces licensing and forwards `/api/*` requests (including `cookie`, `set-cookie`, `authorization`, `idempotency-key`, `x-api-key`) upstream when active.

---

## API Reference

| Method | Endpoint | Auth | Purpose |
| :--- | :--- | :---: | :--- |
| `GET` | `/api/health` | Public | Healthcheck (`ok`, `uptimeSec`) for Docker / monitors |
| `GET` | `/api/public-key` | Public | Returns Hub Ed25519 public key (64 hex) |
| `POST` | `/api/heartbeat` | Key | Exact-match validation + rate limit; returns signed 6h lease (`leaseB64`, `leaseSig`) |
| `POST` | `/api/alert` | Public | Cooldown + global rate-limited Telegram & per-license webhook alert |
| `POST` | `/api/admin/login` | Public | `scrypt` password check; sets `HttpOnly` `sk_session` cookie (3 tries → 15m lock) |
| `POST` | `/api/admin/logout` | Public | Clears admin session cookie |
| `GET` | `/api/admin/audit` | Admin | Lists recent admin audit events (last 100) |
| `POST` | `/api/admin/password` | Admin | Changes admin password (`currentPassword`, `newPassword`) |
| `GET` | `/api/admin/licenses` | Admin | Lists licenses, `publicKeyHex`, and summary `stats` |
| `POST` | `/api/admin/licenses` | Admin | Creates and signs a new license |
| `PATCH` | `/api/admin/licenses/:id` | Admin | `TOGGLE`, `EXTEND` (+days), `REVOKE` (permanent), or `UPDATE` (`clientName`, `allowedHosts`, `tier`, `webhookUrl`, `notes`) |
| `DELETE` | `/api/admin/licenses/:id` | Admin | Permanently deletes a license |

> Note: Editing `clientName`, `allowedHosts`, `tier`, or extending duration **re-signs** the license with Ed25519. Update the client's `LICENSE_KEY` environment variable after any change that re-signs the key.

---

## Environment Variables

| Variable | Default | Description |
| :--- | :--- | :--- |
| `PORT` / `HOST` | `4100` / `127.0.0.1` | Hub bind port and address |
| `DATA_DIR` | `./data` | Storage directory for `master_key.json` and `store.json` |
| `HUB_ADMIN_PASSWORD` | *(required in prod)* | Admin login password (minimum 8 chars) |
| `HUB_SESSION_SECRET` | *(derived)* | Optional HMAC session secret (`>= 16` chars) |
| `HUB_PRIVATE_KEY_HEX` | *(auto-generated)* | Optional Ed25519 PKCS#8 private key in hex |
| `HUB_TELEGRAM_BOT_TOKEN` | `""` | Optional Telegram bot token for alerts |
| `HUB_TELEGRAM_CHAT_ID` | `""` | Optional Telegram chat/channel ID |
| `HUB_TRUST_PROXY` | `0` | Set `1` **only** behind a trusted reverse proxy (Nginx/Caddy/Cloudflare) |
| `HUB_ALLOW_LOCAL_HEARTBEAT` | `0` | Set `1` to globally allow `localhost`/`127.0.0.1` in heartbeats |
| `HUB_MAX_ALERTS_PER_MIN` | `12` | Global `/api/alert` rate cap per minute |

---

## Repository Structure

```text
shutkey/
├── assets/                   # Animated SVG banner, architecture flow & icons
├── packages/
│   ├── core/
│   │   ├── crypto.js         # Ed25519, lease, scrypt & session token helpers
│   │   └── lockdown.js       # Configurable dark HTTP 503 screen
│   ├── hub/
│   │   ├── store.js          # Cached atomic store, audit log, stats & SSRF guard
│   │   ├── server.js         # Hardened node:http Hub API & webhook dispatcher
│   │   └── dashboard.html    # Matte-dark Admin UI (drawer, edit, revoke, audit)
│   ├── sdk/
│   │   └── index.js          # Client SDK + adaptive heartbeat + Express middleware
│   └── cli/
│       └── cli.js            # keygen / issue / verify / inspect CLI
├── examples/
│   └── client-shell/         # Variant A thin proxy shell
├── skills/
│   └── shutkey/              # AI agent integration guide (SKILL.md)
├── test/
│   └── shutkey.test.js       # Unit, CLI, SSRF, XFF, CSRF & end-to-end HTTP tests
├── .github/workflows/        # GitHub Actions CI (Node 20 & 22)
├── Dockerfile
├── docker-compose.yml
├── SECURITY.md
└── LICENSE
```

## Testing

```bash
npm test
```

Runs **7 test suites** covering Ed25519 signing/tampering, expiry, legacy HMAC rejection, lease/nonce verification, full SSRF IP matrix, production password enforcement, CLI end-to-end flow, CSRF origin check, `allowedHosts` re-signing, webhooks, permanent `REVOKE`, in-app password rotation, audit log, global alert limit, and `X-Forwarded-For` spoofing protection.

## License

[MIT](./LICENSE)
