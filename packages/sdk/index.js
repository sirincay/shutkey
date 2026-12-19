import crypto from "node:crypto";
import {
  isHostAllowed,
  normalizeHost,
  publicKeyFromHex,
  sha256Hex,
  verifyLease,
  verifyLicenseOffline,
} from "../core/crypto.js";
import { renderLockdownHtml } from "../core/lockdown.js";

const ACTIVE_INTERVAL_MS = 2 * 60 * 1000; // normal isleyende 2 deqeden bir
const LOCKED_INTERVAL_MS = 15 * 1000; // blokda olanda 15 saniyeden bir yoxlasin ki tez acilsin
const ALERT_COOLDOWN_MS = 10 * 60 * 1000;

export function createLicenseGuard({
  publicKeyHex,
  hubUrl,
  licenseKey,
  host,
  allowLocal = false,
  brand = "Shut Key",
  contactUrl = "",
  contactLabel = "Elaqe saxla",
  websiteUrl = "",
  activeIntervalMs = ACTIVE_INTERVAL_MS,
  lockedIntervalMs = LOCKED_INTERVAL_MS,
}) {
  const pubKeyObj = publicKeyFromHex(publicKeyHex);
  const cleanHub = String(hubUrl || "").replace(/\/+$/, "");
  const cleanHost = normalizeHost(host || "localhost");
  const key = String(licenseKey || "").trim();

  let lease = null;
  let timer = null;
  let lastAlertAt = 0;

  const state = {
    locked: true,
    reason: "Lisenziya hele yoxlanmayib.",
    host: cleanHost,
  };

  async function sendAlert(reason, ip = "server", force = false) {
    if (!cleanHub) return;
    const now = Date.now();
    if (!force && now - lastAlertAt < ALERT_COOLDOWN_MS) return;
    lastAlertAt = now;
    try {
      await fetch(`${cleanHub}/api/alert`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        signal: AbortSignal.timeout(5000),
        body: JSON.stringify({ licenseKey: key.slice(0, 300), reason, host: cleanHost, ip }),
      });
    } catch {}
  }

  async function checkNow() {
    const offline = verifyLicenseOffline(key, pubKeyObj);
    if (!offline.valid) {
      lease = null;
      state.locked = true;
      state.reason = offline.reason;
      return { allowed: false, status: "INVALID", reason: offline.reason };
    }

    if (!isHostAllowed(cleanHost, offline.payload, { allowLocal })) {
      lease = null;
      state.locked = true;
      state.reason = `Bu acar "${cleanHost}" domeni ucun deyil.`;
      return { allowed: false, status: "HOST_MISMATCH", reason: state.reason };
    }

    const nonce = crypto.randomBytes(16).toString("hex");
    const keyHash = sha256Hex(key);

    try {
      const res = await fetch(`${cleanHub}/api/heartbeat`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        signal: AbortSignal.timeout(5000),
        body: JSON.stringify({ licenseKey: key, host: cleanHost, nonce }),
      });
      const data = await res.json().catch(() => ({}));

      if (res.ok && data.allowed && data.leaseB64 && data.leaseSig) {
        const verified = verifyLease(data.leaseB64, data.leaseSig, pubKeyObj, {
          licenseKey: key,
          host: cleanHost,
          nonce,
        });
        if (!verified.valid) {
          lease = null;
          state.locked = true;
          state.reason = verified.reason;
          return { allowed: false, status: "INVALID_LEASE", reason: verified.reason };
        }
        lease = { keyHash, host: cleanHost, graceUntilMs: verified.graceUntilMs };
        state.locked = false;
        state.reason = "";
        return { allowed: true, status: "ACTIVE", graceUntil: verified.graceUntil };
      }

      // Merkez aciq sekilde redd etdise lease-i derhal sifirlayiriq
      lease = null;
      state.locked = true;
      state.reason = data.reason || "Lisenziya merkezden dayandirilib.";
      return { allowed: false, status: data.status || "DENIED", reason: state.reason };
    } catch {
      // Hub acilmirsa yalniz vaxti kecmemis imzali lease varsa muveqqeti islesin
      if (lease && lease.keyHash === keyHash && lease.host === cleanHost && Date.now() <= lease.graceUntilMs) {
        state.locked = false;
        return { allowed: true, status: "ACTIVE", offlineGrace: true };
      }
      state.locked = true;
      state.reason = "Merkez servere baglanmaq olmadi ve aktiv lease yoxdur.";
      return { allowed: false, status: "HUB_UNREACHABLE", reason: state.reason };
    }
  }

  function startHeartbeatLoop(onChange) {
    stopHeartbeatLoop();
    const tick = () => {
      const delay = state.locked ? lockedIntervalMs : activeIntervalMs;
      timer = setTimeout(async () => {
        const wasLocked = state.locked;
        const result = await checkNow();
        if (!wasLocked && state.locked) {
          await sendAlert(state.reason, "server", true);
        }
        if (onChange) onChange(result);
        tick();
      }, delay);
      if (typeof timer.unref === "function") timer.unref();
    };
    tick();
  }

  function stopHeartbeatLoop() {
    if (timer) {
      clearTimeout(timer);
      timer = null;
    }
  }

  function expressMiddleware() {
    return (req, res, next) => {
      if (!state.locked) return next();
      sendAlert(state.reason, req.ip || "unknown");
      if (req.path?.startsWith("/api/")) {
        return res.status(503).json({
          ok: false,
          code: "LICENSE_LOCKED",
          error: state.reason,
        });
      }
      return res.status(503).type("html").send(
        renderLockdownHtml({
          reason: state.reason,
          host: cleanHost,
          brand,
          contactUrl,
          contactLabel,
          websiteUrl,
        })
      );
    };
  }

  return {
    checkNow,
    startHeartbeatLoop,
    stopHeartbeatLoop,
    sendAlert,
    expressMiddleware,
    isLocked: () => state.locked,
    getReason: () => state.reason,
  };
}
