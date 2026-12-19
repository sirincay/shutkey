import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import net from "node:net";
import {
  generateKeyPair,
  hashPassword,
  normalizeHost,
  privateKeyFromHex,
  publicKeyFromHex,
  sha256Hex,
  signLicense,
  verifyPassword,
} from "../core/crypto.js";

const MAX_AUDIT_LOGS = 500;

// Fayli birbasa ustune yazmaq evezine temp -> rename edirik ki crash olsa baza korlanmasin
function writeJsonAtomic(filePath, data) {
  const dir = path.dirname(filePath);
  fs.mkdirSync(dir, { recursive: true });
  const tmp = `${filePath}.${crypto.randomBytes(6).toString("hex")}.tmp`;
  fs.writeFileSync(tmp, JSON.stringify(data, null, 2), "utf8");
  fs.renameSync(tmp, filePath);
}

// Hostlari vergul ve ya array-den temizleyib unik siyahi qaytarir
function parseHostsList(domain, rawHosts) {
  const cleanDomain = normalizeHost(domain);
  const items = Array.isArray(rawHosts)
    ? rawHosts
    : String(rawHosts || "")
        .split(",")
        .map((s) => s.trim())
        .filter(Boolean);

  const hostSet = new Set();
  if (cleanDomain) hostSet.add(cleanDomain);
  for (const h of items) {
    const c = normalizeHost(h);
    if (c) hostSet.add(c);
  }
  return [...hostSet];
}

// Daxili/loopback/metadata IP-leri yoxlayir (SSRF qorumasi ucun)
function isPrivateOrLocalHost(hostname) {
  const h = String(hostname || "").toLowerCase().replace(/^\[|\]$/g, "");
  if (!h) return true;
  if (
    h === "localhost" ||
    h.endsWith(".localhost") ||
    h.endsWith(".local") ||
    h === "metadata.google.internal" ||
    h === "metadata"
  ) {
    return true;
  }

  // IPv4-mapped IPv6 (::ffff:127.0.0.1) formasini aciriq
  const v4Mapped = h.match(/^::ffff:(\d+\.\d+\.\d+\.\d+)$/i);
  const target = v4Mapped ? v4Mapped[1] : h;

  const ipVer = net.isIP(target);
  if (ipVer === 4) {
    const parts = target.split(".").map(Number);
    const [a, b] = parts;
    if (a === 0 || a === 10 || a === 127) return true; // 0/8, 10/8, 127/8
    if (a === 169 && b === 254) return true; // link-local / AWS-GCP metadata
    if (a === 172 && b >= 16 && b <= 31) return true; // 172.16/12
    if (a === 192 && b === 168) return true; // 192.168/16
    if (a === 100 && b >= 64 && b <= 127) return true; // CGNAT 100.64/10
    if (a >= 224) return true; // multicast / reserved
  }

  if (ipVer === 6) {
    if (target === "::" || target === "::1") return true;
    if (target.startsWith("fe8") || target.startsWith("fe9") || target.startsWith("fea") || target.startsWith("feb")) return true; // fe80::/10
    if (target.startsWith("fc") || target.startsWith("fd")) return true; // fc00::/7
  }

  // Hex / onluq tek reqem IP hiylelerini de bloklayiriq (mes: 2130706433 ve ya 0x7f000001)
  if (/^\d+$/.test(target) || /^0x[0-9a-f]+$/i.test(target)) return true;

  return false;
}

// Webhook URL yalniz http/https olsun ve daxili sebekeye gede bilmesin
export function sanitizeWebhookUrl(raw, { allowPrivate = false } = {}) {
  const input = String(raw ?? "").trim();
  if (!input) return "";
  let parsed;
  try {
    parsed = new URL(input);
  } catch {
    throw new Error("Webhook URL formatı düzgün deyil.");
  }
  if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
    throw new Error("Webhook yalnız http:// və ya https:// ola bilər.");
  }
  if (parsed.username || parsed.password) {
    throw new Error("Webhook URL daxilində istifadəçi adı/şifrə ola bilməz.");
  }
  if (!allowPrivate && isPrivateOrLocalHost(parsed.hostname)) {
    throw new Error("Webhook daxili və ya lokal IP ünvanına yönəldilə bilməz.");
  }
  return parsed.toString();
}

export function createStore({
  dataDir,
  privateKeyHexEnv,
  adminPasswordEnv,
  allowPrivateWebhooks = false,
} = {}) {
  const dir = path.resolve(dataDir || "./data");
  const keyFile = path.join(dir, "master_key.json");
  const storeFile = path.join(dir, "store.json");

  fs.mkdirSync(dir, { recursive: true });

  // Master Ed25519 acarini env-den ve ya data/master_key.json-dan gotururuk
  let masterKey;
  if (privateKeyHexEnv && privateKeyHexEnv.trim()) {
    const privHex = privateKeyHexEnv.trim().toLowerCase();
    const privObj = privateKeyFromHex(privHex);
    const pubDer = crypto.createPublicKey(privObj).export({ format: "der", type: "spki" }).toString("hex");
    const pubHex = pubDer.slice(-64);
    masterKey = { privateKeyPkcs8Hex: privHex, publicKeyHex: pubHex };
  } else if (fs.existsSync(keyFile)) {
    masterKey = JSON.parse(fs.readFileSync(keyFile, "utf8"));
  } else {
    masterKey = generateKeyPair();
    writeJsonAtomic(keyFile, masterKey);
  }

  const privateKeyObj = privateKeyFromHex(masterKey.privateKeyPkcs8Hex);
  const publicKeyObj = publicKeyFromHex(masterKey.publicKeyHex);

  // Yaddasda tek state saxlayiriq ki paralel heartbeat-lar bir-birinin yazisini ezmesin
  let stateCache = null;

  function load() {
    if (stateCache) return stateCache;
    if (!fs.existsSync(storeFile)) {
      stateCache = {
        adminPasswordHash: adminPasswordEnv ? hashPassword(adminPasswordEnv) : null,
        licenses: [],
        auditLogs: [],
      };
      writeJsonAtomic(storeFile, stateCache);
      return stateCache;
    }
    const parsed = JSON.parse(fs.readFileSync(storeFile, "utf8"));
    if (!Array.isArray(parsed.licenses)) parsed.licenses = [];
    if (!Array.isArray(parsed.auditLogs)) parsed.auditLogs = [];
    // Env-de sifre verilibse ve bazada yoxdursa hashleyib yaziriq
    if (!parsed.adminPasswordHash && adminPasswordEnv) {
      parsed.adminPasswordHash = hashPassword(adminPasswordEnv);
      writeJsonAtomic(storeFile, parsed);
    }
    stateCache = parsed;
    return stateCache;
  }

  function save() {
    writeJsonAtomic(storeFile, load());
  }

  function addAudit({ action, target = "", ip = "system", detail = "" }) {
    const state = load();
    state.auditLogs.unshift({
      at: new Date().toISOString(),
      action: String(action || "unknown").slice(0, 48),
      target: String(target || "").slice(0, 120),
      ip: String(ip || "unknown").slice(0, 80),
      detail: String(detail || "").slice(0, 220),
    });
    if (state.auditLogs.length > MAX_AUDIT_LOGS) {
      state.auditLogs.length = MAX_AUDIT_LOGS;
    }
    save();
  }

  function listAuditLogs(limit = 100) {
    const max = Math.min(Math.max(Number(limit) || 100, 1), MAX_AUDIT_LOGS);
    return load().auditLogs.slice(0, max);
  }

  function buildLicenseKey(lic) {
    const payload = {
      client: lic.clientName,
      domain: lic.domain,
      tier: lic.tier,
      allowedHosts: lic.allowedHosts,
      issuedAt: new Date().toISOString(),
      expiresAt: lic.expiresAt,
    };
    return signLicense(payload, privateKeyObj);
  }

  function listLicenses() {
    return load().licenses;
  }

  function getStats() {
    const licenses = load().licenses;
    const now = Date.now();
    const soonLimit = now + 14 * 86_400_000;

    let active = 0;
    let suspended = 0;
    let revoked = 0;
    let expired = 0;
    let expiringSoon = 0;
    let tamperEvents = 0;

    for (const l of licenses) {
      const expMs = Date.parse(l.expiresAt);
      const isExp = Number.isFinite(expMs) && now > expMs;
      if (isExp) expired += 1;
      if (l.status === "REVOKED") {
        revoked += 1;
        suspended += 1;
      } else if (l.status === "ACTIVE" && !isExp) {
        active += 1;
        if (Number.isFinite(expMs) && expMs <= soonLimit && expMs < Date.parse("2090-01-01")) {
          expiringSoon += 1;
        }
      } else if (l.status !== "ACTIVE") {
        suspended += 1;
      }
      tamperEvents += Number(l.tamperAttempts || 0);
    }

    return {
      total: licenses.length,
      active,
      suspended,
      revoked,
      expired,
      expiringSoon,
      tamperEvents,
    };
  }

  function findByExactKey(licenseKey) {
    const clean = String(licenseKey ?? "").trim();
    if (!clean) return null;
    return load().licenses.find((l) => l.key === clean) || null;
  }

  function changeAdminPassword(currentPassword, newPassword, ip = "unknown") {
    const state = load();
    if (!state.adminPasswordHash || !verifyPassword(currentPassword, state.adminPasswordHash)) {
      addAudit({ action: "password_change_failed", ip, detail: "Köhnə şifrə yanlışdır" });
      return { ok: false, error: "Hazırkı şifrə yanlışdır." };
    }
    const next = String(newPassword || "");
    if (next.length < 8) {
      return { ok: false, error: "Yeni şifrə ən azı 8 simvol olmalıdır." };
    }
    state.adminPasswordHash = hashPassword(next);
    save();
    addAudit({ action: "password_changed", ip, detail: "İdarəçi şifrəsi yeniləndi" });
    return { ok: true };
  }

  function createLicense({
    clientName,
    domain,
    allowedHosts = [],
    tier = "PRO",
    durationDays = 30,
    notes = "",
    webhookUrl = "",
    ip = "unknown",
  }) {
    const cleanDomain = normalizeHost(domain);
    if (!cleanDomain) throw new Error("Domen boş ola bilməz.");

    const hosts = parseHostsList(cleanDomain, allowedHosts);
    const cleanWebhook = sanitizeWebhookUrl(webhookUrl, { allowPrivate: allowPrivateWebhooks });

    const days = Number(durationDays);
    const expiresAt =
      days === -1 || days >= 36500
        ? "2099-12-31T23:59:59.999Z"
        : new Date(Date.now() + Math.max(1, days || 30) * 86_400_000).toISOString();

    const record = {
      id: `lic_${Date.now()}_${crypto.randomBytes(3).toString("hex")}`,
      clientName: String(clientName || cleanDomain).trim().slice(0, 120),
      domain: cleanDomain,
      allowedHosts: hosts,
      tier: String(tier || "PRO").toUpperCase().slice(0, 24),
      status: "ACTIVE",
      key: "",
      keyHashPrefix: "",
      issuedAt: new Date().toISOString(),
      expiresAt,
      notes: String(notes || "").slice(0, 400),
      webhookUrl: cleanWebhook,
      heartbeatCount: 0,
      tamperAttempts: 0,
      lastHeartbeatAt: null,
      lastHeartbeatIp: null,
      lastHeartbeatHost: null,
    };

    record.key = buildLicenseKey(record);
    record.keyHashPrefix = sha256Hex(record.key).slice(0, 16);

    load().licenses.unshift(record);
    save();
    addAudit({ action: "license_created", target: record.domain, ip, detail: `${record.clientName} (${record.tier})` });
    return record;
  }

  function updateLicense(id, { clientName, allowedHosts, tier, notes, webhookUrl }, ip = "unknown") {
    const state = load();
    const lic = state.licenses.find((l) => l.id === id);
    if (!lic) return null;

    let shouldResign = false;

    if (typeof clientName === "string" && clientName.trim()) {
      const next = clientName.trim().slice(0, 120);
      if (next !== lic.clientName) {
        lic.clientName = next;
        shouldResign = true;
      }
    }

    if (allowedHosts !== undefined) {
      const nextHosts = parseHostsList(lic.domain, allowedHosts);
      if (JSON.stringify(nextHosts) !== JSON.stringify(lic.allowedHosts)) {
        lic.allowedHosts = nextHosts;
        shouldResign = true;
      }
    }

    if (typeof tier === "string" && tier.trim()) {
      const nextTier = tier.trim().toUpperCase().slice(0, 24);
      if (nextTier !== lic.tier) {
        lic.tier = nextTier;
        shouldResign = true;
      }
    }

    if (notes !== undefined) {
      lic.notes = String(notes || "").slice(0, 400);
    }

    if (webhookUrl !== undefined) {
      lic.webhookUrl = sanitizeWebhookUrl(webhookUrl, { allowPrivate: allowPrivateWebhooks });
    }

    // Host, ad ve ya paket deyisdikde acar yeniden Ed25519 ile imzalanir
    if (shouldResign) {
      lic.key = buildLicenseKey(lic);
      lic.keyHashPrefix = sha256Hex(lic.key).slice(0, 16);
      lic.issuedAt = new Date().toISOString();
    }

    save();
    addAudit({
      action: "license_updated",
      target: lic.domain,
      ip,
      detail: shouldResign ? "Yeniləndi və yenidən imzalandı" : "Məlumat yeniləndi",
    });
    return { license: lic, resigned: shouldResign };
  }

  function toggleStatus(id, ip = "unknown") {
    const state = load();
    const lic = state.licenses.find((l) => l.id === id);
    if (!lic) return null;
    // REVOKED edilmis acari tesadufen geri acmaq olmaz
    if (lic.status === "REVOKED") {
      throw new Error("Ləğv edilmiş açar yenidən aktivləşdirilə bilməz.");
    }
    lic.status = lic.status === "ACTIVE" ? "SUSPENDED" : "ACTIVE";
    save();
    addAudit({ action: "license_toggled", target: lic.domain, ip, detail: `Status -> ${lic.status}` });
    return lic;
  }

  function revokeLicense(id, ip = "unknown") {
    const state = load();
    const lic = state.licenses.find((l) => l.id === id);
    if (!lic) return null;
    lic.status = "REVOKED";
    lic.revokedAt = new Date().toISOString();
    save();
    addAudit({ action: "license_revoked", target: lic.domain, ip, detail: "Daimi ləğv edildi" });
    return lic;
  }

  function extendLicense(id, addDays = 30, ip = "unknown") {
    const state = load();
    const lic = state.licenses.find((l) => l.id === id);
    if (!lic) return null;
    if (lic.status === "REVOKED") {
      throw new Error("Ləğv edilmiş açarın müddəti uzadıla bilməz.");
    }
    const baseMs = Math.max(Date.now(), Date.parse(lic.expiresAt) || Date.now());
    const newExp = new Date(baseMs + Math.max(1, Number(addDays) || 30) * 86_400_000).toISOString();
    lic.expiresAt = newExp;
    lic.key = buildLicenseKey(lic);
    lic.keyHashPrefix = sha256Hex(lic.key).slice(0, 16);
    lic.issuedAt = new Date().toISOString();
    save();
    addAudit({ action: "license_extended", target: lic.domain, ip, detail: `+${Math.max(1, Number(addDays) || 30)} gün` });
    return lic;
  }

  function deleteLicense(id, ip = "unknown") {
    const state = load();
    const target = state.licenses.find((l) => l.id === id);
    if (!target) return false;
    state.licenses = state.licenses.filter((l) => l.id !== id);
    save();
    addAudit({ action: "license_deleted", target: target.domain, ip, detail: target.clientName });
    return true;
  }

  function recordHeartbeat(id, { ip, host, tampered = false }) {
    const state = load();
    const lic = state.licenses.find((l) => l.id === id);
    if (!lic) return;
    lic.heartbeatCount = (lic.heartbeatCount || 0) + 1;
    lic.lastHeartbeatAt = new Date().toISOString();
    lic.lastHeartbeatIp = String(ip || "unknown").slice(0, 80);
    lic.lastHeartbeatHost = normalizeHost(host || "");
    if (tampered) lic.tamperAttempts = (lic.tamperAttempts || 0) + 1;
    save();
  }

  return {
    masterKey,
    privateKeyObj,
    publicKeyObj,
    getAdminPasswordHash: () => load().adminPasswordHash,
    changeAdminPassword,
    listLicenses,
    listAuditLogs,
    addAudit,
    getStats,
    findByExactKey,
    createLicense,
    updateLicense,
    toggleStatus,
    revokeLicense,
    extendLicense,
    deleteLicense,
    recordHeartbeat,
  };
}
