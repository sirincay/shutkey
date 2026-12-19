<p align="center">
  <b>English</b> · <a href="./README.az.md">Azərbaycanca</a>
</p>

<img src="./assets/hero-en.svg" width="100%" alt="Shut Key — Self-hosted licensing for Node.js" />

<h1 align="center">Ship your app. Stay in control of access.</h1>

<p align="center">
  Issue domain-bound licenses for Node.js apps from your own server.<br />
  Set a trial period, pause one customer or restore access without a redeploy.
</p>

<p align="center">
  <a href="#quick start"><b>Quick start</b></a> &nbsp; · &nbsp;
  <a href="#express">Express SDK</a> &nbsp; · &nbsp;
  <a href="#api-reference">API</a> &nbsp; · &nbsp;
  <a href="./SECURITY.md">Security</a> &nbsp; · &nbsp;
  <a href="./LICENSE">AGPL-3.0</a>
</p>

## One dashboard for every customer

Find a customer by domain, check the last heartbeat and see which licenses expire in the next 14 days. Open the audit log to trace a change.

[![Shut Key dashboard with sample customers. Click to enlarge.](./assets/dashboard-en.png)](./assets/dashboard-en.png)

## What happens when you pause a license?

Studio’s trial ends. You pause its license while the other two customers keep working. At the next check, the SDK blocks protected requests. Resume Studio’s license and the next successful check opens access again.

![Studio API responds with 200 when active and 503 after a pause](./assets/flow-en.svg)

*Time compressed. The SDK checks every 2 minutes while active and every 15 seconds while locked.*

<details>
<summary><b>Copied deployments, network outages and permanent revocation</b></summary>

- **Another domain** — The SDK verifies the Ed25519 signature and checks the configured host against the license. A mismatch returns HTTP 503 on protected routes.
- **Hub offline** — An existing signed lease remains usable until its expiry, normally six hours after the last successful check. A restart clears it. An explicit denial discards it immediately.
- **Permanent revocation** — Use `REVOKE` only when you intend to retire the key. Restoring access requires a new key.

</details>

> **Deployment boundary** — The guard controls requests, not whether a Node.js process starts. Anyone who can edit the deployed source can remove the guard or change its configured host. Keep sensitive logic on infrastructure you control and authenticate upstream requests. See the [thin proxy example](./examples/client-shell/server.js).

## Quick start

Use Node.js 22 for the commands below. From a fresh checkout, create your local configuration.

```bash
git clone https://github.com/sirincay/shutkey.git
cd shutkey
cp .env.example .env
```

Set a unique, strong `HUB_ADMIN_PASSWORD` in `.env`, then start the Hub.

```bash
node --env-file=.env packages/hub/server.js
```

Open the [dashboard](http://127.0.0.1:4100), sign in and copy the public key. Select **New key**, enter the customer domain and save the issued license in the customer app’s server environment.

**Docker Compose** — For Docker, set `HOST=0.0.0.0` and `DATA_DIR=/data` in `.env` before running `docker compose up -d`. Compose publishes port 4100 on all interfaces. Restrict access and use HTTPS. Keep `.env` and `data/` private and back up the signing key.

## Express

In an existing Express app with ES modules, copy `packages/sdk` and `packages/core` together. Set these variables on the app server and mount the guard before protected routes.

| Variable | Value |
| --- | --- |
| `HUB_URL` | `https://licenses.example.com` |
| `HUB_PUBLIC_KEY_HEX` | Public key copied from the dashboard |
| `LICENSE_KEY` | Signed license for this customer |
| `CLIENT_DOMAIN` | `studio.example` |

```js
import express from "express";
import { createLicenseGuard } from "./packages/sdk/index.js";

const app = express();
const guard = createLicenseGuard({
  hubUrl: process.env.HUB_URL,
  publicKeyHex: process.env.HUB_PUBLIC_KEY_HEX,
  licenseKey: process.env.LICENSE_KEY,
  host: process.env.CLIENT_DOMAIN,
});

await guard.checkNow();
guard.startHeartbeatLoop();
app.use(guard.expressMiddleware());
app.get("/", (req, res) => res.send("Studio"));
app.listen(3000);
```

**Try it locally.** Set `HUB_URL=http://127.0.0.1:4100` in the app environment with the Hub running locally. Open [Studio](http://127.0.0.1:3000), pause the sample license and refresh after the next check. Resume and refresh again.

<a id="cli-reference"></a>
<details>
<summary><b>CLI Reference</b></summary>

```bash
# Generate a new Ed25519 keypair
node packages/cli/cli.js keygen

# Issue a signed license key (-1 sets expiry to 2099-12-31)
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

# Package a project for delivery with SDK attached (.env/.git/node_modules skipped)
node packages/cli/cli.js pack --src ./my-app --out ./dist-client --minify

# Optional stronger obfuscation (uses npx javascript-obfuscator)
node packages/cli/cli.js pack --src ./my-app --out ./dist-client --minify --strong
```

</details>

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

<a id="environment-variables"></a>
<details>
<summary><b>Environment Variables</b></summary>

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

</details>

<details>
<summary><b>Repository Structure</b></summary>

```text
shutkey/
├── assets/                   # Dashboard screenshot, animations and icons
├── packages/
│   ├── core/
│   │   ├── crypto.js         # Ed25519, lease, scrypt & session token helpers
│   │   └── lockdown.js       # Configurable dark HTTP 503 screen
│   ├── hub/
│   │   ├── store.js          # Cached atomic store, audit log, stats & SSRF guard
│   │   ├── server.js         # Hardened node:http Hub API & webhook dispatcher
│   │   └── dashboard.html    # Matte-dark EN/AZ Admin UI (drawer, edit, revoke, audit)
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

</details>

## Testing

```bash
npm test
```

[AGPL-3.0 License](./LICENSE) (attribution required: [github.com/sirincay/shutkey](https://github.com/sirincay/shutkey)) · [Security policy](./SECURITY.md)
