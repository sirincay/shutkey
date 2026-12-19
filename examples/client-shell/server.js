import http from "node:http";
import { createLicenseGuard } from "../../packages/sdk/index.js";
import { renderLockdownHtml } from "../../packages/core/lockdown.js";

// Variant A numunesi: Musteriye yalniz bu nazik proxy gedir, esas kod oz serverinde qalir
const PORT = Number(process.env.PORT || 3050);
const HOST = process.env.BIND_HOST || "127.0.0.1";
const BACKEND_URL = (process.env.BACKEND_URL || "").replace(/\/+$/, "");
const CLIENT_DOMAIN = process.env.CLIENT_DOMAIN || "localhost";
const TRUST_PROXY = process.env.TRUST_PROXY === "1";
const MAX_BODY_BYTES = 12 * 1024 * 1024; // 12 MB limit

const guard = createLicenseGuard({
  publicKeyHex: process.env.HUB_PUBLIC_KEY_HEX || "",
  hubUrl: process.env.HUB_URL || "http://127.0.0.1:4100",
  licenseKey: process.env.LICENSE_KEY || "",
  host: CLIENT_DOMAIN,
  allowLocal: process.env.ALLOW_LOCAL === "1",
  brand: process.env.BRAND_NAME || "Shut Key",
  contactUrl: process.env.CONTACT_URL || "",
});

await guard.checkNow();
guard.startHeartbeatLoop();

function getIp(req) {
  if (TRUST_PROXY && typeof req.headers["x-forwarded-for"] === "string") {
    return req.headers["x-forwarded-for"].split(",")[0].trim();
  }
  return req.socket?.remoteAddress || "unknown";
}

const server = http.createServer(async (req, res) => {
  if (guard.isLocked()) {
    guard.sendAlert(guard.getReason(), getIp(req));
    if ((req.url || "").startsWith("/api/")) {
      res.writeHead(503, { "Content-Type": "application/json; charset=utf-8" });
      return res.end(JSON.stringify({ ok: false, code: "LICENSE_LOCKED", error: guard.getReason() }));
    }
    res.writeHead(503, { "Content-Type": "text/html; charset=utf-8" });
    return res.end(renderLockdownHtml({ reason: guard.getReason(), host: CLIENT_DOMAIN }));
  }

  if (!BACKEND_URL) {
    res.writeHead(200, { "Content-Type": "text/plain; charset=utf-8" });
    return res.end("Client shell aktivdir. Sorgulari yoneltmek ucun BACKEND_URL teyin et.");
  }

  try {
    const target = `${BACKEND_URL}${req.url || "/"}`;
    const isBodyMethod = !["GET", "HEAD"].includes(req.method || "");
    let body;

    if (isBodyMethod) {
      let size = 0;
      const chunks = [];
      for await (const chunk of req) {
        size += chunk.length;
        if (size > MAX_BODY_BYTES) {
          res.writeHead(413, { "Content-Type": "application/json; charset=utf-8" });
          return res.end(JSON.stringify({ ok: false, error: "Sorqu hecmi cox boyukdur." }));
        }
        chunks.push(chunk);
      }
      body = chunks.length ? Buffer.concat(chunks) : undefined;
    }

    // Lazimli login/auth/cookie basliqlarini esas servere otururuk
    const headers = {
      "x-license-key": process.env.LICENSE_KEY || "",
      "x-client-host": CLIENT_DOMAIN,
      "x-forwarded-for": getIp(req),
    };
    const forwardList = ["content-type", "accept", "authorization", "cookie", "idempotency-key", "x-api-key"];
    for (const h of forwardList) {
      if (req.headers[h]) headers[h] = req.headers[h];
    }

    const upstream = await fetch(target, {
      method: req.method,
      headers,
      body,
      redirect: "manual",
      signal: AbortSignal.timeout(20_000),
    });

    const outHeaders = {};
    const ct = upstream.headers.get("content-type");
    if (ct) outHeaders["Content-Type"] = ct;
    const loc = upstream.headers.get("location");
    if (loc) outHeaders["Location"] = loc;
    const setCookies = upstream.headers.getSetCookie?.();
    if (setCookies?.length) outHeaders["Set-Cookie"] = setCookies;

    const buf = Buffer.from(await upstream.arrayBuffer());
    res.writeHead(upstream.status, outHeaders);
    return res.end(buf);
  } catch {
    res.writeHead(502, { "Content-Type": "application/json; charset=utf-8" });
    return res.end(JSON.stringify({ ok: false, error: "Esas servere baglanmaq olmadi." }));
  }
});

server.listen(PORT, HOST, () => {
  console.log(`Client shell acildi: http://${HOST}:${PORT}`);
});
