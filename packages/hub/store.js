import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import {
  generateKeyPair,
  hashPassword,
  normalizeHost,
  privateKeyFromHex,
  publicKeyFromHex,
  sha256Hex,
  signLicense,
} from "../core/crypto.js";

// Fayli birbasa ustune yazmaq evezine temp -> rename edirik ki elektrik/crash olsa baza korlanmasin
function writeJsonAtomic(filePath, data) {
  const dir = path.dirname(filePath);
  fs.mkdirSync(dir, { recursive: true });
  const tmp = `${filePath}.${crypto.randomBytes(6).toString("hex")}.tmp`;
  fs.writeFileSync(tmp, JSON.stringify(data, null, 2), "utf8");
  fs.renameSync(tmp, filePath);
}

// Hostlari vergul ve ya array-den temizleyib unik siyahı qaytarir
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

// Webhook URL yalniz http/https olsun ve metadata/link-local unvanlara getmesin
export function sanitizeWebhookUrl(raw) {
  const input = String(raw ?? "").trim();
  if (!input) return "";
  try {
    const parsed = new URL(input);
    if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
      throw new Error("Webhook yalniz http:// ve ya https:// ola biler.");
    }
    const h = parsed.hostname.toLowerCase();
    if (h === "169.254.169.254" || h === "metadata.google.internal") {
      throw new Error("Bu webhook unvanina icaze yoxdur.");
    }
    return parsed.toString();
  } catch (err) {
    if (err.message.includes("Webhook") || err.message.includes("icaze")) throw err;
    throw new Error("Webhook URL formati duzgun deyil.");
  }
}

export function createStore({ dataDir, privateKeyHexEnv, adminPasswordEnv } = {}) {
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

  function load() {
    if (!fs.existsSync(storeFile)) {
      const initial = {
        adminPasswordHash: adminPasswordEnv ? hashPassword(adminPasswordEnv) : null,
        licenses: [],
      };
      writeJsonAtomic(storeFile, initial);
      return initial;
    }
    const parsed = JSON.parse(fs.readFileSync(storeFile, "utf8"));
    if (!Array.isArray(parsed.licenses)) parsed.licenses = [];
    // Env-de yeni sifre verilibse ve bazada yoxdursa hashleyib yaziriq
    if (!parsed.adminPasswordHash && adminPasswordEnv) {
      parsed.adminPasswordHash = hashPassword(adminPasswordEnv);
      writeJsonAtomic(storeFile, parsed);
    }
    return parsed;
  }

  function save(state) {
    writeJsonAtomic(storeFile, state);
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
    let expired = 0;
    let expiringSoon = 0;
    let tamperEvents = 0;

    for (const l of licenses) {
      const expMs = Date.parse(l.expiresAt);
      const isExp = Number.isFinite(expMs) && now > expMs;
      if (isExp) expired += 1;
      if (l.status === "ACTIVE" && !isExp) {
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

  function createLicense({
    clientName,
    domain,
    allowedHosts = [],
    tier = "PRO",
    durationDays = 30,
    notes = "",
    webhookUrl = "",
  }) {
    const cleanDomain = normalizeHost(domain);
    if (!cleanDomain) throw new Error("Domen bos ola bilmez.");

    const hosts = parseHostsList(cleanDomain, allowedHosts);
    const cleanWebhook = sanitizeWebhookUrl(webhookUrl);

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

    const state = load();
    state.licenses.unshift(record);
    save(state);
    return record;
  }

  function updateLicense(id, { clientName, allowedHosts, tier, notes, webhookUrl }) {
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
      lic.webhookUrl = sanitizeWebhookUrl(webhookUrl);
    }

    // Host, ad ve ya paket deyisdikde acar yeniden Ed25519 ile imzalanir
    if (shouldResign) {
      lic.key = buildLicenseKey(lic);
      lic.keyHashPrefix = sha256Hex(lic.key).slice(0, 16);
      lic.issuedAt = new Date().toISOString();
    }

    save(state);
    return { license: lic, resigned: shouldResign };
  }

  function toggleStatus(id) {
    const state = load();
    const lic = state.licenses.find((l) => l.id === id);
    if (!lic) return null;
    lic.status = lic.status === "ACTIVE" ? "SUSPENDED" : "ACTIVE";
    save(state);
    return lic;
  }

  function extendLicense(id, addDays = 30) {
    const state = load();
    const lic = state.licenses.find((l) => l.id === id);
    if (!lic) return null;
    const baseMs = Math.max(Date.now(), Date.parse(lic.expiresAt) || Date.now());
    const newExp = new Date(baseMs + Math.max(1, Number(addDays) || 30) * 86_400_000).toISOString();
    lic.expiresAt = newExp;
    // Vaxt deyisdiyi ucun yeni Ed25519 imzali acar duzelir
    lic.key = buildLicenseKey(lic);
    lic.keyHashPrefix = sha256Hex(lic.key).slice(0, 16);
    lic.issuedAt = new Date().toISOString();
    save(state);
    return lic;
  }

  function deleteLicense(id) {
    const state = load();
    const before = state.licenses.length;
    state.licenses = state.licenses.filter((l) => l.id !== id);
    if (state.licenses.length === before) return false;
    save(state);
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
    save(state);
  }

  return {
    masterKey,
    privateKeyObj,
    publicKeyObj,
    getAdminPasswordHash: () => load().adminPasswordHash,
    listLicenses,
    getStats,
    findByExactKey,
    createLicense,
    updateLicense,
    toggleStatus,
    extendLicense,
    deleteLicense,
    recordHeartbeat,
  };
}
