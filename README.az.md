<div align="center">

<img src="./assets/banner.svg" alt="shutkey banner" width="100%" />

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
  <img src="./assets/architecture.svg" alt="shutkey arxitektura" width="100%" />
</p>

## Esas imkanlar

| | Funksiya | Qisa izah |
| :-: | :--- | :--- |
| <img src="./assets/icon-ed25519.svg" width="24" alt="" /> | **Yalniz Ed25519** | Musteri terefde yalniz aciq acar (`publicKeyHex`) qalir. Gizli acar hec vaxt hub serverinden cixmir. |
| <img src="./assets/icon-lease.svg" width="24" alt="" /> | **6 saatliq imzali lease** | Merkez muveqqeti acilmasa yalniz vaxti bitmemis imzali lease varsa isleyir, yoxsa `503` ile dayanir. |
| <img src="./assets/icon-killswitch.svg" width="24" alt="" /> | **Suretli kill-switch** | Normal isleyende **2 deqeden bir**, blokda olanda **15 saniyeden bir** yoxlayir ki, acan kimi tez qayitsin. |
| <img src="./assets/icon-alert.svg" width="24" alt="" /> | **Telegram ve Webhook** | Dayandirma ve icazesiz cehdlerde Telegram bildiris (10 deq spam limitli) ve her lisenziyaya ayri webhook gonderir. |

Elave olaraq:
- **Sifir elave paket** — temiz Node.js (`>= 20`) ile isleyir.
- **Hazir Admin panel** — statistika kartlari, axtaris/filtr, `allowedHosts` ve webhook redakte modali, tamper saygaci, `scrypt` sifre hash-i ve 3 sehv cehdde 15 deq blok.
- **Atomik yaddas** — baza fayli temp fayl -> rename ile yazilir ki, server cokse de korlanmasin.
- **Docker + CI** — `/api/health`, `Dockerfile`, `docker-compose.yml` ve GitHub Actions testleri hazirdir.

---

## Tez ise salmaq

```bash
cp .env.example .env
# .env icinde HUB_ADMIN_PASSWORD deyis (istesen Telegram token + chat id elave et)
npm run hub
```

Brauzerde `http://127.0.0.1:4100` ac, daxil ol, `Public Key`-i kopyala ve ilk acari yarat.

Docker ile:
```bash
cp .env.example .env
docker compose up -d
```

---

## Sayta / Bota qosmaq (SDK)

```js
import express from "express";
import { createLicenseGuard } from "./packages/sdk/index.js";

const app = express();

const guard = createLicenseGuard({
  publicKeyHex: process.env.HUB_PUBLIC_KEY_HEX,
  hubUrl: process.env.HUB_URL,
  licenseKey: process.env.LICENSE_KEY,
  host: process.env.CLIENT_DOMAIN,
  brand: "Menim Brendim",
  contactUrl: "https://t.me/username",
  contactLabel: "Elaqe saxla",
});

await guard.checkNow();
guard.startHeartbeatLoop();
app.use(guard.expressMiddleware());
```

## CLI komandalari

```bash
node packages/cli/cli.js keygen
node packages/cli/cli.js issue --private <hex> --domain example.com --hosts www.example.com --days 30
node packages/cli/cli.js verify --public <hex> --key LIC....
node packages/cli/cli.js inspect LIC....
```

## Biznes kodunu tam qorumaq (Variant A)

Eger musteriye oz kodunu umumiyyetle vermek istemirsense, esas backend-i oz serverinde saxla ve musteriye yalniz `examples/client-shell/server.js` proxy faylini ver.

## Testleri ise salmaq

```bash
npm test
```

## Lisenziya
[MIT](./LICENSE)
