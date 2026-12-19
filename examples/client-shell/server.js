import http from "node:http";
import { createLicenseGuard } from "../../packages/sdk/index.js";
import { renderLockdownHtml } from "../../packages/core/lockdown.js";

// Variant A numunesi: Musteriye yalniz bu nazik proxy gedir, esas kod oz serverinde qalir
const PORT = Number(process.env.PORT || 3050);
const HOST = process.env.BIND_HOST || "127.0.0.1";
const BACKEND_URL = (process.env.BACKEND_URL || "").replace(/\/+$/, "");
const CLIENT_DOMAIN = process.env.CLIENT_DOMAIN || "localhost";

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

const server = http.createServer(async (req, res) => {
  if (guard.isLocked()) {
    const ip = req.socket?.remoteAddress || "unknown";
    guard.sendAlert(guard.getReason(), ip);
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
    const chunks = [];
    for await (const chunk of req) chunks.push(chunk);
    const body = chunks.length && !["GET", "HEAD"].includes(req.method || "") ? Buffer.concat(chunks) : undefined;

    const upstream = await fetch(target, {
      method: req.method,
      headers: {
        "content-type": req.headers["content-type"] || "application/json",
        "x-license-key": process.env.LICENSE_KEY || "",
        "x-client-host": CLIENT_DOMAIN,
      },
      body,
      signal: AbortSignal.timeout(20_000),
    });

    const buf = Buffer.from(await upstream.arrayBuffer());
    res.writeHead(upstream.status, {
      "Content-Type": upstream.headers.get("content-type") || "application/octet-stream",
    });
    return res.end(buf);
  } catch {
    res.writeHead(502, { "Content-Type": "application/json; charset=utf-8" });
    return res.end(JSON.stringify({ ok: false, error: "Esas servere baglanmaq olmadi." }));
  }
});

server.listen(PORT, HOST, () => {
  console.log(`Client shell acildi: http://${HOST}:${PORT}`);
});
