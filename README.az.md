<div align="center">

<img src="./assets/banner.svg" alt="Shut Key banner" width="100%" />

<br /><br />

<img src="https://img.shields.io/badge/Node.js-%E2%89%A520-111113?style=for-the-badge&logo=nodedotjs&logoColor=10b981&labelColor=09090b" alt="Node.js >= 20" />
<img src="https://img.shields.io/badge/Paket-0%20elave-111113?style=for-the-badge&labelColor=09090b&color=10b981" alt="0 elave paket" />
<img src="https://img.shields.io/badge/Kripto-Ed25519-111113?style=for-the-badge&labelColor=09090b&color=52525b" alt="Ed25519" />
<img src="https://img.shields.io/badge/Docker-Hazir-111113?style=for-the-badge&logo=docker&logoColor=2496ed&labelColor=09090b" alt="Docker" />
<img src="https://img.shields.io/badge/Lisenziya-MIT-111113?style=for-the-badge&labelColor=09090b&color=52525b" alt="MIT" />

<p>
  <a href="./README.md">English</a> &nbsp;·&nbsp; <strong>Azərbaycanca</strong>
</p>

<p>
  Oz serverinde isleyen sade ve guclu lisenziya sistemi.<br />
  <strong>Ed25519 imza</strong>, <strong>6 saatliq imzali lease</strong>, uzaqdan dayandirma (kill-switch), webhook ve Telegram xeberdarliq hamisi bir yerde.
</p>

</div>

---

## Nece isleyir

<p align="center">
  <img src="./assets/architecture.svg" alt="Shut Key arxitektura" width="100%" />
</p>

## Esas imkanlar

| | Funksiya | Qisa izah |
| :-: | :--- | :--- |
| <img src="./assets/icon-ed25519.svg" width="24" alt="" /> | **Yalniz Ed25519** | Musteri terefde yalniz aciq acar (`publicKeyHex`) qalir. Gizli acar hec vaxt hub serverinden cixmir. Kohne HMAC qebul edilmir. |
| <img src="./assets/icon-lease.svg" width="24" alt="" /> | **6 saatliq imzali lease** | Merkez muveqqeti acilmasa yalniz vaxti bitmemis imzali lease varsa isleyir, yoxsa `503` ile dayanir. |
| <img src="./assets/icon-killswitch.svg" width="24" alt="" /> | **Suretli kill-switch** | Normal isleyende **2 deqeden bir**, blokda olanda **15 saniyeden bir** yoxlayir ki, acan kimi tez qayitsin. |
| <img src="./assets/icon-alert.svg" width="24" alt="" /> | **Telegram ve Webhook** | Dayandirma ve icazesiz cehdlerde Telegram bildiris (10 deq spam limitli, deqiqede qlobal limitli) ve SSRF qorumali webhook gonderir. |

### Elave ustunlukler
- **Sifir elave paket** — temiz Node.js (`>= 20`) ile isleyir (`node:http`, `node:crypto`, `node:net`, `node:fs`, `node:test`).
- **Guclu Admin Panel** — statistika kartlari, axtaris/filtr, acilan yeni acar drawer-i, host/webhook redakte modali, daimi **`REVOKE`** (geri acmaq olmaz), **`Loq`** (audit qeydleri + sifre deyisme), `scrypt` sifre hash-i, `HttpOnly` sessiya ve 3 sehv cehdde 15 deq blok.
- **Tehluke qorumalari** — `X-Forwarded-For` yalniz `HUB_TRUST_PROXY=1` olanda oxunur, mutasiya eden admin sorgularinda `Origin` (CSRF) yoxlamasi, `Content-Security-Policy`, webhook SSRF bloku ve bounded rate limit.
- **Production-da zeif sifre qadagasi** — `NODE_ENV=production` olanda `HUB_ADMIN_PASSWORD` bos ve ya 8 simvoldan qisadirsa server acilmir.
- **Docker + CI** — `/api/health`, `Dockerfile`, `docker-compose.yml` ve GitHub Actions testleri hazirdir.

---

## Tez ise salmaq

### 1) Node.js (`>= 20`) ile

```bash
cp .env.example .env
# .env icinde guclu HUB_ADMIN_PASSWORD yaz (istesen Telegram token + chat id elave et)
npm run hub
```

Brauzerde **`http://127.0.0.1:4100`** ac, daxil ol, **`Public Key`**-i kopyala ve ilk acari yarat.

### 2) Docker Compose ile

```bash
cp .env.example .env
docker compose up -d
```

Baza ve master Ed25519 acari `./data` qovlugunda saxlanilir (`/data`).

---

## Sayta / Bota qosmaq (SDK)

```js
import express from "express";
import { createLicenseGuard } from "./packages/sdk/index.js";

const app = express();

const guard = createLicenseGuard({
  publicKeyHex: process.env.HUB_PUBLIC_KEY_HEX,
  hubUrl: process.env.HUB_URL,            // mes: https://lisenziya.seninsayt.az
  licenseKey: process.env.LICENSE_KEY,    // LIC.<payload>.<sig128>
  host: process.env.CLIENT_DOMAIN,        // mes: musteri.az
  brand: "Menim Brendim",
  contactUrl: "https://t.me/username",
  contactLabel: "Elaqe saxla",
  websiteUrl: "https://seninsayt.az",
});

// Acilisda derhal yoxla (fail-closed)
await guard.checkNow();
// Aktiv olanda 2 deq, blokda olanda 15 san interval ile yoxla
guard.startHeartbeatLoop();

// En birinci middleware kimi qos ki, blokda olanda HTTP 503 qaytarsin
app.use(guard.expressMiddleware());
```

---

## CLI komandalari

```bash
# Yeni Ed25519 acar cutu yarat
node packages/cli/cli.js keygen

# Imzali lisenziya acari cixar (-1 = omurluk 2099-12-31)
node packages/cli/cli.js issue \
  --private <pkcs8_hex> \
  --domain example.com \
  --hosts www.example.com,api.example.com \
  --client "Musteri Adi" \
  --tier PRO \
  --days 30

# Acari oflayn yalniz public key ile yoxla
node packages/cli/cli.js verify --public <pub_hex> --key LIC....

# Acarin icindeki melumata bax
node packages/cli/cli.js inspect LIC....
```

---

## Biznes kodunu tam qorumaq (Variant A — Thin Proxy Shell)

Eger musteriye oz esas kodunu umumiyyetle vermek istemirsense, backend-i oz serverinde saxla ve musteriye yalniz `examples/client-shell/server.js` proxy faylini ver. Lisenziya aktiv olanda `/api/*` sorgularini (`cookie`, `set-cookie`, `authorization`, `idempotency-key`, `x-api-key` daxil) oz serverine yonlendirir, baglananda `503` gosterir.

---

## API siyahi

| Metod | Endpoint | Giris | Ne edir |
| :--- | :--- | :---: | :--- |
| `GET` | `/api/health` | Aciq | Docker / monitor ucun saglamliq yoxlamasi (`ok`, `uptimeSec`) |
| `GET` | `/api/public-key` | Aciq | Hub Ed25519 aciq acar (64 hex) |
| `POST` | `/api/heartbeat` | Acar | Deqiq acar yoxlamasi + rate limit; 6 saatliq imzali lease qaytarir |
| `POST` | `/api/alert` | Aciq | Cooldown + qlobal limitli Telegram ve webhook xeberdarliq |
| `POST` | `/api/admin/login` | Aciq | `scrypt` sifre yoxlamasi; `HttpOnly` `sk_session` cookie (3 sehv -> 15 deq blok) |
| `POST` | `/api/admin/logout` | Aciq | Admin sessiya cookie-ni temizleyir |
| `GET` | `/api/admin/audit` | Admin | Son 100 admin emeliyyati (loq) |
| `POST` | `/api/admin/password` | Admin | Admin sifresini deyisir (`currentPassword`, `newPassword`) |
| `GET` | `/api/admin/licenses` | Admin | Butun acarlar, `publicKeyHex` ve `stats` |
| `POST` | `/api/admin/licenses` | Admin | Yeni Ed25519 imzali acar yaradir |
| `PATCH` | `/api/admin/licenses/:id` | Admin | `TOGGLE`, `EXTEND` (+gun), `REVOKE` (daimi legv), `UPDATE` (ad/host/paket/webhook/qeyd) |
| `DELETE` | `/api/admin/licenses/:id` | Admin | Acari bazadan silir |

> Qeyd: `clientName`, `allowedHosts`, `tier` deyisende ve ya muddet uzadanda acar **yeniden Ed25519 ile imzalanir**. Bele olanda musterinin `.env` icindeki `LICENSE_KEY` deyerini yenile.

---

## .env deyisenleri

| Deyisen | Varsayilan | Izahi |
| :--- | :--- | :--- |
| `PORT` / `HOST` | `4100` / `127.0.0.1` | Hub port ve IP |
| `DATA_DIR` | `./data` | `master_key.json` ve `store.json` qovlugu |
| `HUB_ADMIN_PASSWORD` | *(prod-da mutleq)* | Admin giris sifresi (en az 8 simvol) |
| `HUB_SESSION_SECRET` | *(avtomatik)* | Isteye bagli HMAC sessiya acari (`>= 16` simvol) |
| `HUB_PRIVATE_KEY_HEX` | *(avtomatik)* | Isteye bagli Ed25519 PKCS#8 gizli acar (hex) |
| `HUB_TELEGRAM_BOT_TOKEN` | `""` | Xeberdarliq ucun Telegram bot tokeni |
| `HUB_TELEGRAM_CHAT_ID` | `""` | Xeberdarliq ucun Telegram chat/kanal ID |
| `HUB_TRUST_PROXY` | `0` | **Yalniz** Nginx / Caddy / Cloudflare arxasindasansa `1` et |
| `HUB_ALLOW_LOCAL_HEARTBEAT` | `0` | `1` etsen `localhost`/`127.0.0.1` her acarda kecer |
| `HUB_MAX_ALERTS_PER_MIN` | `12` | Deqiqede maksimum `/api/alert` sayi |

---

## Qovluq strukturu

```text
shutkey/
├── assets/                   # Animasiyali SVG banner, arxitektura ve ikonlar
├── packages/
│   ├── core/
│   │   ├── crypto.js         # Ed25519, lease, scrypt ve sessiya tokeni
│   │   └── lockdown.js       # Qara HTTP 503 blok ekrani
│   ├── hub/
│   │   ├── store.js          # Atomik baza, cache, audit loq, stats ve SSRF qorumasi
│   │   ├── server.js         # Guclendirilmis node:http Hub API ve webhook
│   │   └── dashboard.html    # Admin panel (drawer, redakte, revoke, loq, sifre)
│   ├── sdk/
│   │   └── index.js          # Client SDK + adaptiv heartbeat + Express middleware
│   └── cli/
│       └── cli.js            # keygen / issue / verify / inspect CLI
├── examples/
│   └── client-shell/         # Variant A nazik proxy qabigi
├── skills/
│   └── shutkey/              # AI agent inteqrasiya qaydasi (SKILL.md)
├── test/
│   └── shutkey.test.js       # Kripto, CLI, SSRF, XFF, CSRF ve HTTP testleri
├── .github/workflows/        # GitHub Actions CI (Node 20 ve 22)
├── Dockerfile
├── docker-compose.yml
├── SECURITY.md
└── LICENSE
```

---

## Testler

```bash
npm test
```

**7 test bloku** avtomatik yoxlanir:
- Ed25519 imzalama, bitme tarixi, saxta imza ve kohne HMAC reddi
- Imzali `lease` ve `nonce` yoxlamasi
- SSRF qorumasi (`12` daxili/lokal/metadata/hex IP testi)
- Production-da bos ve ya qisa admin sifresi qadagasi
- CLI `keygen -> issue -> verify -> inspect` axini
- Hub API: `/api/health`, CSRF `Origin` bloku, webhook, `allowedHosts` yeniden imzalama, daimi `REVOKE`, `Loq` audit, sifre deyisme ve qlobal `/api/alert` limiti
- Saxta `X-Forwarded-For` IP ile login lockout kecme cehdinin bloklanmasi

## Tehlukesizlik qeydi

Etrafli melumat ucun [SECURITY.md](./SECURITY.md) faylina bax. Unutma: musteriye aciq server source kodu verilirse (Variant B), root huququ olan biri kodu deyise biler. Tam qoruma ucun **Variant A (`examples/client-shell/`)** istifade et.

## Lisenziya

[MIT](./LICENSE)
