import crypto from "node:crypto";

// Ed25519 aciq/gizli acar basliqlari (DER formati ucun)
const ED25519_SPKI_PREFIX = "302a300506032b6570032100";
const DEFAULT_LEASE_GRACE_MS = 6 * 60 * 60 * 1000; // 6 saat
const MAX_LEASE_GRACE_MS = 24 * 60 * 60 * 1000; // en coxu 24 saat

export function sha256Hex(value) {
  return crypto.createHash("sha256").update(String(value ?? ""), "utf8").digest("hex");
}

export function normalizeHost(raw) {
  const input = String(raw ?? "").trim();
  if (!input) return "";
  try {
    if (input.startsWith("http://") || input.startsWith("https://")) {
      return new URL(input).hostname.toLowerCase();
    }
  } catch {}
  return input.split(":")[0].toLowerCase().trim();
}

// Yeni Ed25519 acar cutu duzeldir
// privateKeyPkcs8Hex yalniz hub serverinde qalir, publicKeyHex musteriye gedir
export function generateKeyPair() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync("ed25519");
  const spki = publicKey.export({ format: "der", type: "spki" }).toString("hex");
  const rawPub = spki.startsWith(ED25519_SPKI_PREFIX)
    ? spki.slice(ED25519_SPKI_PREFIX.length)
    : spki;
  const privateKeyPkcs8Hex = privateKey.export({ format: "der", type: "pkcs8" }).toString("hex");
  return { publicKeyHex: rawPub, privateKeyPkcs8Hex };
}

export function publicKeyFromHex(publicKeyHex) {
  const clean = String(publicKeyHex ?? "").trim().toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(clean)) {
    throw new Error("Public key 64 simvollu hex olmalidir.");
  }
  return crypto.createPublicKey({
    key: Buffer.from(ED25519_SPKI_PREFIX + clean, "hex"),
    format: "der",
    type: "spki",
  });
}

export function privateKeyFromHex(privateKeyPkcs8Hex) {
  const clean = String(privateKeyPkcs8Hex ?? "").trim().toLowerCase();
  if (!clean || clean.length % 2 !== 0) {
    throw new Error("Private key hex formatinda olmalidir.");
  }
  return crypto.createPrivateKey({
    key: Buffer.from(clean, "hex"),
    format: "der",
    type: "pkcs8",
  });
}

export function signEd25519(dataStr, privateKeyObj) {
  return crypto.sign(null, Buffer.from(String(dataStr), "utf8"), privateKeyObj).toString("hex");
}

// Ed25519 imzasi hemise 128 hex simvol (64 bayt) olur, kohne HMAC-lari buraxmiriq
export function verifyEd25519(dataStr, sigHex, publicKeyObj) {
  if (!sigHex || typeof sigHex !== "string" || !/^[0-9a-f]{128}$/i.test(sigHex)) {
    return false;
  }
  try {
    return crypto.verify(
      null,
      Buffer.from(String(dataStr), "utf8"),
      publicKeyObj,
      Buffer.from(sigHex, "hex")
    );
  } catch {
    return false;
  }
}

// Lisenziya formati: LIC.<payloadBase64Url>.<ed25519SigHex128>
export function signLicense(payload, privateKeyObj) {
  const payloadB64 = Buffer.from(JSON.stringify(payload), "utf8").toString("base64url");
  const sigHex = signEd25519(payloadB64, privateKeyObj);
  return `LIC.${payloadB64}.${sigHex}`;
}

export function parseLicense(licenseKey) {
  const key = String(licenseKey ?? "").trim();
  if (!key.startsWith("LIC.")) {
    return { ok: false, reason: "Acar LIC. ile baslamalidir." };
  }
  const parts = key.split(".");
  if (parts.length !== 3) {
    return { ok: false, reason: "Acarin strukturu pozulub." };
  }
  try {
    const payload = JSON.parse(Buffer.from(parts[1], "base64url").toString("utf8"));
    return { ok: true, payloadB64: parts[1], sigHex: parts[2], payload };
  } catch {
    return { ok: false, reason: "Acarin icindeki melumat oxunmadi." };
  }
}

export function verifyLicenseOffline(licenseKey, publicKeyObj) {
  const parsed = parseLicense(licenseKey);
  if (!parsed.ok) return { valid: false, reason: parsed.reason };

  if (!verifyEd25519(parsed.payloadB64, parsed.sigHex, publicKeyObj)) {
    return { valid: false, reason: "Ed25519 imzasi duz deyil, acar deyisdirilib ve ya saxtadir." };
  }

  const exp = Date.parse(parsed.payload?.expiresAt);
  if (!Number.isFinite(exp)) {
    return { valid: false, reason: "Acariin bitme tarixi duzgun deyil." };
  }
  if (Date.now() > exp) {
    return { valid: false, reason: "Lisenziyanin vaxti bitib.", payload: parsed.payload };
  }
  return { valid: true, payload: parsed.payload };
}

export function isHostAllowed(host, payload, { allowLocal = false } = {}) {
  const cleanHost = normalizeHost(host);
  if (!cleanHost) return false;

  const locals = ["localhost", "127.0.0.1", "::1"];
  if (allowLocal && locals.includes(cleanHost)) return true;

  if (!payload) return false;
  const set = new Set();
  const add = (value) => {
    const c = normalizeHost(value);
    if (!c) return;
    set.add(c);
    if (!c.startsWith("www.") && !locals.includes(c)) set.add(`www.${c}`);
  };
  add(payload.domain);
  if (Array.isArray(payload.allowedHosts)) {
    for (const h of payload.allowedHosts) add(h);
  }
  return set.has(cleanHost);
}

// Qisa muddetli imzali icaze senedi (lease)
// Musteri hub-a cata bilmese yalniz bu senedin vaxti bitmeyibse muveqqeti isleyir
export function signLease(params, privateKeyObj) {
  const now = Date.now();
  const rawGrace = Number(params.graceMs) || DEFAULT_LEASE_GRACE_MS;
  const graceMs = Math.min(Math.max(rawGrace, 60_000), MAX_LEASE_GRACE_MS);

  const licenseExpMs = Date.parse(params.licenseExpiresAt || "");
  const graceUntilMs = Number.isFinite(licenseExpMs)
    ? Math.min(now + graceMs, licenseExpMs)
    : now + graceMs;

  const leasePayload = {
    v: 2,
    keyHash: sha256Hex(params.licenseKey),
    domain: normalizeHost(params.domain),
    host: normalizeHost(params.host),
    nonce: String(params.nonce || ""),
    status: "ACTIVE",
    issuedAt: new Date(now).toISOString(),
    graceUntil: new Date(graceUntilMs).toISOString(),
    licenseExpiresAt: params.licenseExpiresAt || null,
  };

  const leaseB64 = Buffer.from(JSON.stringify(leasePayload), "utf8").toString("base64url");
  const leaseSig = signEd25519(leaseB64, privateKeyObj);
  return { leaseB64, leaseSig, graceUntil: leasePayload.graceUntil, payload: leasePayload };
}

export function verifyLease(leaseB64, leaseSig, publicKeyObj, expected) {
  if (!leaseB64 || !leaseSig) return { valid: false, reason: "Merkez imzali lease gondermedi." };
  if (!verifyEd25519(leaseB64, leaseSig, publicKeyObj)) {
    return { valid: false, reason: "Lease imzasi kecersizdir." };
  }
  try {
    const lease = JSON.parse(Buffer.from(leaseB64, "base64url").toString("utf8"));
    if (lease.v !== 2 || lease.status !== "ACTIVE") {
      return { valid: false, reason: "Lease statusu aktiv deyil." };
    }
    if (lease.keyHash !== sha256Hex(expected.licenseKey)) {
      return { valid: false, reason: "Lease basqa acara aiddir." };
    }
    if (expected.nonce && lease.nonce !== expected.nonce) {
      return { valid: false, reason: "Lease nonce uygun gelmir." };
    }
    const expectedHost = normalizeHost(expected.host);
    if (expectedHost && lease.host && normalizeHost(lease.host) !== expectedHost) {
      return { valid: false, reason: "Lease basqa domene aiddir." };
    }
    const graceUntilMs = Date.parse(lease.graceUntil);
    if (!Number.isFinite(graceUntilMs) || Date.now() > graceUntilMs) {
      return { valid: false, reason: "Lease vaxti bitib." };
    }
    return { valid: true, graceUntilMs, graceUntil: lease.graceUntil };
  } catch {
    return { valid: false, reason: "Lease oxuna bilmedi." };
  }
}

// Admin sifresini duz metn saxlamamaq ucun scrypt hash
export function hashPassword(password) {
  const salt = crypto.randomBytes(16).toString("hex");
  const hash = crypto.scryptSync(String(password), salt, 64).toString("hex");
  return `${salt}:${hash}`;
}

export function verifyPassword(password, stored) {
  if (!stored || !String(stored).includes(":")) return false;
  const [salt, keyHex] = String(stored).split(":");
  const candidate = crypto.scryptSync(String(password), salt, 64);
  const actual = Buffer.from(keyHex, "hex");
  if (candidate.length !== actual.length) return false;
  return crypto.timingSafeEqual(candidate, actual);
}

// Admin sessiya tokeni: ls.<payloadB64>.<hmacHex64>
export function createSessionToken(secret, ttlMs = 12 * 60 * 60 * 1000) {
  const now = Date.now();
  const payload = { role: "admin", iat: now, exp: now + ttlMs, jti: crypto.randomBytes(12).toString("hex") };
  const payloadB64 = Buffer.from(JSON.stringify(payload), "utf8").toString("base64url");
  const sig = crypto.createHmac("sha256", secret).update(payloadB64).digest("hex");
  return `ls.${payloadB64}.${sig}`;
}

export function verifySessionToken(token, secret) {
  if (!token || typeof token !== "string" || !token.startsWith("ls.")) return false;
  const parts = token.split(".");
  if (parts.length !== 3) return false;
  const [, payloadB64, sigHex] = parts;
  if (!/^[0-9a-f]{64}$/i.test(sigHex)) return false;

  const expected = crypto.createHmac("sha256", secret).update(payloadB64).digest();
  const actual = Buffer.from(sigHex, "hex");
  if (expected.length !== actual.length || !crypto.timingSafeEqual(expected, actual)) return false;

  try {
    const payload = JSON.parse(Buffer.from(payloadB64, "base64url").toString("utf8"));
    return payload.role === "admin" && Number(payload.exp) > Date.now();
  } catch {
    return false;
  }
}
