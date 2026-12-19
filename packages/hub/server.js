import http from "node:http";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  createSessionToken,
  isHostAllowed,
  normalizeHost,
  sha256Hex,
  signLease,
  verifyLicenseOffline,
  verifyPassword,
  verifySessionToken,
} from "../core/crypto.js";
import { createStore } from "./store.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const dashboardPath = path.join(__dirname, "dashboard.html");
const startedAt = Date.now();

function escapeHtml(v) {
  return String(v ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;");
}

function readBody(req, maxBytes = 100_000) {
  return new Promise((resolve, reject) => {
    let size = 0;
    const chunks = [];
    req.on("data", (chunk) => {
      size += chunk.length;
      if (size > maxBytes) {
        req.destroy();
        reject(new Error("BODY_TOO_LARGE"));
        return;
      }
      chunks.push(chunk);
    });
    req.on("end", () => {
      const raw = Buffer.concat(chunks).toString("utf8");
      if (!raw) return resolve({});
      try {
        resolve(JSON.parse(raw));
      } catch {
        reject(new Error("INVALID_JSON"));
      }
    });
    req.on("error", reject);
  });
}

function sendJson(res, status, data, extraHeaders = {}) {
  const body = JSON.stringify(data);
  res.writeHead(status, {
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    ...extraHeaders,
  });
  res.end(body);
}

function parseCookies(req) {
  const out = {};
  const header = req.headers.cookie || "";
  for (const part of header.split(";")) {
    const idx = part.indexOf("=");
    if (idx === -1) continue;
    out[part.slice(0, idx).trim()] = decodeURIComponent(part.slice(idx + 1).trim());
  }
  return out;
}

function getClientIp(req) {
  const xf = req.headers["x-forwarded-for"];
  if (typeof xf === "string" && xf.trim()) return xf.split(",")[0].trim();
  return req.socket?.remoteAddress || "unknown";
}

export function createHubServer(options = {}) {
  const dataDir = options.dataDir ?? process.env.DATA_DIR ?? "./data";
  const adminPassword = options.adminPassword ?? process.env.HUB_ADMIN_PASSWORD ?? "admin1234";
  const allowLocalHeartbeat =
    options.allowLocalHeartbeat ?? process.env.HUB_ALLOW_LOCAL_HEARTBEAT === "1";
  const tgToken = options.telegramBotToken ?? process.env.HUB_TELEGRAM_BOT_TOKEN ?? "";
  const tgChatId = options.telegramChatId ?? process.env.HUB_TELEGRAM_CHAT_ID ?? "";
  const isProd = process.env.NODE_ENV === "production";

  const store = createStore({
    dataDir,
    privateKeyHexEnv: options.privateKeyHex ?? process.env.HUB_PRIVATE_KEY_HEX,
    adminPasswordEnv: adminPassword,
  });

  const envSecret = options.sessionSecret ?? process.env.HUB_SESSION_SECRET ?? "";
  const sessionSecret =
    envSecret.length >= 16
      ? envSecret
      : sha256Hex(`sk_session_v1:${store.masterKey.privateKeyPkcs8Hex}`);

  // 3 sehv giris cehdinden sonra 15 deq blok
  const loginAttempts = new Map();
  // Eyni host/IP ucun 10 deq icinde tekrar spam olmasin
  const alertCooldown = new Map();

  function isAuthed(req) {
    const auth = req.headers.authorization || "";
    if (auth.startsWith("Bearer ") && verifySessionToken(auth.slice(7).trim(), sessionSecret)) {
      return true;
    }
    const cookies = parseCookies(req);
    return verifySessionToken(cookies.sk_session, sessionSecret);
  }

  // Eger lisenziyaya ayrica webhookUrl qoyulubsa ona da hadise gonderirik
  async function fireWebhook(webhookUrl, event, data) {
    if (!webhookUrl) return;
    try {
      await fetch(webhookUrl, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-ShutKey-Event": event,
        },
        signal: AbortSignal.timeout(4000),
        body: JSON.stringify({ event, timestamp: new Date().toISOString(), data }),
      });
    } catch {}
  }

  async function sendTelegramAlert(payload) {
    if (!tgToken || !tgChatId) return { ok: true, sent: false, reason: "Telegram ayarlanmayib." };
    const text =
      `<b>Shut Key Xeberdarliq</b>\n\n` +
      `<b>Host:</b> <code>${escapeHtml(payload.host || "bilinmir")}</code>\n` +
      `<b>IP:</b> <code>${escapeHtml(payload.ip || "bilinmir")}</code>\n` +
      `<b>Sebeb:</b> ${escapeHtml(payload.reason || "Qeyri-qanuni cehd")}\n` +
      `<b>Vaxt:</b> ${new Date().toISOString()}`;
    try {
      const r = await fetch(`https://api.telegram.org/bot${tgToken}/sendMessage`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        signal: AbortSignal.timeout(5000),
        body: JSON.stringify({ chat_id: tgChatId, text, parse_mode: "HTML" }),
      });
      return { ok: r.ok, sent: r.ok };
    } catch {
      return { ok: false, sent: false };
    }
  }

  const server = http.createServer(async (req, res) => {
    const url = new URL(req.url || "/", `http://${req.headers.host || "localhost"}`);
    const pathname = url.pathname;
    const method = req.method || "GET";
    const ip = getClientIp(req);

    try {
      // Admin sehifesi (tek fayl HTML)
      if (method === "GET" && (pathname === "/" || pathname === "/admin")) {
        const html = fs.readFileSync(dashboardPath, "utf8");
        res.writeHead(200, {
          "Content-Type": "text/html; charset=utf-8",
          "X-Frame-Options": "DENY",
          "X-Content-Type-Options": "nosniff",
        });
        return res.end(html);
      }

      // Docker / monitoring ucun saglamliq yoxlamasi
      if (method === "GET" && pathname === "/api/health") {
        return sendJson(res, 200, {
          ok: true,
          service: "shutkey",
          uptimeSec: Math.floor((Date.now() - startedAt) / 1000),
        });
      }

      // Aciq public key (musteri SDK-ya qoymaq ucun)
      if (method === "GET" && pathname === "/api/public-key") {
        return sendJson(res, 200, { ok: true, publicKeyHex: store.masterKey.publicKeyHex });
      }

      // Client heartbeat - yalniz deqiq uygun acarla isleyir, yoxdursa 403
      if (method === "POST" && pathname === "/api/heartbeat") {
        const body = await readBody(req);
        const licenseKey = String(body.licenseKey || "").trim();
        const host = normalizeHost(body.host || "");
        const nonce = String(body.nonce || "").slice(0, 64);

        if (!licenseKey) {
          return sendJson(res, 400, { allowed: false, status: "INVALID", reason: "licenseKey gonderilmeyib." });
        }

        const offline = verifyLicenseOffline(licenseKey, store.publicKeyObj);
        if (!offline.valid) {
          return sendJson(res, 403, { allowed: false, status: "INVALID", reason: offline.reason });
        }

        const record = store.findByExactKey(licenseKey);
        if (!record) {
          return sendJson(res, 403, {
            allowed: false,
            status: "UNKNOWN",
            reason: "Bu acar merkezde tapilmadi ve ya silinib.",
          });
        }

        if (record.status !== "ACTIVE") {
          store.recordHeartbeat(record.id, { ip, host, tampered: true });
          fireWebhook(record.webhookUrl, "license.blocked_heartbeat", { id: record.id, domain: record.domain, host, ip, status: record.status });
          return sendJson(res, 403, {
            allowed: false,
            status: record.status,
            reason: "Lisenziya merkezden dayandirilib.",
          });
        }

        if (Date.now() > Date.parse(record.expiresAt)) {
          store.recordHeartbeat(record.id, { ip, host, tampered: false });
          return sendJson(res, 403, {
            allowed: false,
            status: "EXPIRED",
            reason: "Lisenziyanin vaxti bitib.",
          });
        }

        if (!isHostAllowed(host, { domain: record.domain, allowedHosts: record.allowedHosts }, { allowLocal: allowLocalHeartbeat })) {
          store.recordHeartbeat(record.id, { ip, host, tampered: true });
          fireWebhook(record.webhookUrl, "license.host_mismatch", { id: record.id, domain: record.domain, host, ip });
          return sendJson(res, 403, {
            allowed: false,
            status: "HOST_MISMATCH",
            reason: `Bu acar "${host}" domeni ucun deyil.`,
          });
        }

        store.recordHeartbeat(record.id, { ip, host, tampered: false });
        const lease = signLease(
          {
            licenseKey,
            domain: record.domain,
            host,
            nonce,
            licenseExpiresAt: record.expiresAt,
          },
          store.privateKeyObj
        );

        return sendJson(res, 200, {
          allowed: true,
          status: "ACTIVE",
          clientName: record.clientName,
          domain: record.domain,
          expiresAt: record.expiresAt,
          graceUntil: lease.graceUntil,
          leaseB64: lease.leaseB64,
          leaseSig: lease.leaseSig,
        });
      }

      // Xeberdarliq endpoint-i (spam limitli)
      if (method === "POST" && pathname === "/api/alert") {
        const body = await readBody(req);
        const host = normalizeHost(body.host || "");
        if (["localhost", "127.0.0.1", "::1"].includes(host) && !body.forceLocal) {
          return sendJson(res, 200, { ok: true, sent: false, skipped: "localhost" });
        }
        const coolKey = `${ip}:${host}`;
        const last = alertCooldown.get(coolKey) || 0;
        if (Date.now() - last < 10 * 60 * 1000) {
          return sendJson(res, 200, { ok: true, sent: false, skipped: "cooldown" });
        }
        alertCooldown.set(coolKey, Date.now());

        const lic = body.licenseKey ? store.findByExactKey(body.licenseKey) : null;
        if (lic?.webhookUrl) {
          fireWebhook(lic.webhookUrl, "license.alert", { id: lic.id, domain: lic.domain, host, ip, reason: body.reason });
        }
        const out = await sendTelegramAlert({ host, ip, reason: body.reason });
        return sendJson(res, 200, out);
      }

      // Admin login / logout
      if (method === "POST" && pathname === "/api/admin/login") {
        const attempt = loginAttempts.get(ip) || { count: 0, lockedUntil: 0 };
        if (Date.now() < attempt.lockedUntil) {
          return sendJson(res, 429, { ok: false, error: "Cox sehv cehd. 15 deqiqe gozle." });
        }
        const body = await readBody(req);
        const storedHash = store.getAdminPasswordHash();
        if (!storedHash || !verifyPassword(body.password || "", storedHash)) {
          attempt.count += 1;
          if (attempt.count >= 3) {
            attempt.lockedUntil = Date.now() + 15 * 60 * 1000;
            attempt.count = 0;
          }
          loginAttempts.set(ip, attempt);
          return sendJson(res, 401, { ok: false, error: "Sifre sehvdir." });
        }
        loginAttempts.delete(ip);
        const token = createSessionToken(sessionSecret);
        const cookie = `sk_session=${encodeURIComponent(token)}; HttpOnly; SameSite=Lax; Path=/; Max-Age=43200${isProd ? "; Secure" : ""}`;
        return sendJson(res, 200, { ok: true, token }, { "Set-Cookie": cookie });
      }

      if (method === "POST" && pathname === "/api/admin/logout") {
        const clear = `sk_session=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0${isProd ? "; Secure" : ""}`;
        return sendJson(res, 200, { ok: true }, { "Set-Cookie": clear });
      }

      // Burdan asagi butun /api/admin/* sorgulari sessiya teleb edir
      if (pathname.startsWith("/api/admin/")) {
        if (!isAuthed(req)) {
          return sendJson(res, 401, { ok: false, error: "Giris teleb olunur." });
        }

        if (method === "GET" && pathname === "/api/admin/licenses") {
          return sendJson(res, 200, {
            ok: true,
            publicKeyHex: store.masterKey.publicKeyHex,
            stats: store.getStats(),
            licenses: store.listLicenses(),
          });
        }

        if (method === "POST" && pathname === "/api/admin/licenses") {
          const body = await readBody(req);
          const lic = store.createLicense(body);
          fireWebhook(lic.webhookUrl, "license.created", { id: lic.id, domain: lic.domain, expiresAt: lic.expiresAt });
          return sendJson(res, 201, { ok: true, license: lic });
        }

        const match = pathname.match(/^\/api\/admin\/licenses\/([^/]+)$/);
        if (match) {
          const id = decodeURIComponent(match[1]);
          if (method === "PATCH") {
            const body = await readBody(req);
            if (body.action === "UPDATE") {
              const result = store.updateLicense(id, body);
              if (!result) return sendJson(res, 404, { ok: false, error: "Tapilmadi." });
              fireWebhook(result.license.webhookUrl, "license.updated", {
                id: result.license.id,
                domain: result.license.domain,
                allowedHosts: result.license.allowedHosts,
                resigned: result.resigned,
              });
              return sendJson(res, 200, { ok: true, license: result.license, resigned: result.resigned });
            }
            const updated =
              body.action === "EXTEND"
                ? store.extendLicense(id, body.addDays)
                : store.toggleStatus(id);
            if (!updated) return sendJson(res, 404, { ok: false, error: "Tapilmadi." });
            fireWebhook(updated.webhookUrl, body.action === "EXTEND" ? "license.extended" : "license.status_changed", {
              id: updated.id,
              domain: updated.domain,
              status: updated.status,
              expiresAt: updated.expiresAt,
            });
            return sendJson(res, 200, { ok: true, license: updated });
          }
          if (method === "DELETE") {
            const deleted = store.deleteLicense(id);
            if (!deleted) return sendJson(res, 404, { ok: false, error: "Tapilmadi." });
            return sendJson(res, 200, { ok: true });
          }
        }
      }

      return sendJson(res, 404, { ok: false, error: "Not found" });
    } catch (err) {
      if (err?.message === "INVALID_JSON") return sendJson(res, 400, { ok: false, error: "JSON duz deyil." });
      if (err?.message === "BODY_TOO_LARGE") return sendJson(res, 413, { ok: false, error: "Sorqu cox boyukdur." });
      if (err?.message && (err.message.includes("Webhook") || err.message.includes("Domen") || err.message.includes("icaze"))) {
        return sendJson(res, 400, { ok: false, error: err.message });
      }
      return sendJson(res, 500, { ok: false, error: "Server xetasi." });
    }
  });

  return { server, store };
}

// Birbasa node packages/hub/server.js kimi cagirilanda ise sal
if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const port = Number(process.env.PORT || 4100);
  const host = process.env.HOST || "127.0.0.1";
  const { server, store } = createHubServer();
  server.listen(port, host, () => {
    console.log(`Shut Key isleyir: http://${host}:${port}`);
    console.log(`Public Key: ${store.masterKey.publicKeyHex}`);
  });
}
