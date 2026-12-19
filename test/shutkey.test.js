import test from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { execFileSync } from "node:child_process";
import {
  generateKeyPair,
  isHostAllowed,
  privateKeyFromHex,
  publicKeyFromHex,
  signLease,
  signLicense,
  verifyLease,
  verifyLicenseOffline,
} from "../packages/core/crypto.js";
import { sanitizeWebhookUrl } from "../packages/hub/store.js";
import { createHubServer } from "../packages/hub/server.js";
import { createLicenseGuard } from "../packages/sdk/index.js";

test("Ed25519 acar imzalama, bitme tarixi ve saxta acar bloklama", () => {
  const pair = generateKeyPair();
  const priv = privateKeyFromHex(pair.privateKeyPkcs8Hex);
  const pub = publicKeyFromHex(pair.publicKeyHex);

  const key = signLicense(
    {
      client: "Test Sayt",
      domain: "example.com",
      allowedHosts: ["example.com", "www.example.com"],
      issuedAt: new Date().toISOString(),
      expiresAt: new Date(Date.now() + 86_400_000).toISOString(),
    },
    priv
  );

  const check = verifyLicenseOffline(key, pub);
  assert.equal(check.valid, true);
  assert.equal(isHostAllowed("example.com", check.payload), true);
  assert.equal(isHostAllowed("www.example.com", check.payload), true);
  assert.equal(isHostAllowed("basqa.com", check.payload), false);

  // Vaxti bitmis acar kecmemelidir
  const expired = signLicense(
    {
      client: "Kohne",
      domain: "example.com",
      issuedAt: new Date(Date.now() - 200_000).toISOString(),
      expiresAt: new Date(Date.now() - 10_000).toISOString(),
    },
    priv
  );
  assert.equal(verifyLicenseOffline(expired, pub).valid, false);

  // Imzani deyisdirsek redd etmelidir
  const tampered = key.slice(0, -2) + (key.endsWith("aa") ? "bb" : "aa");
  assert.equal(verifyLicenseOffline(tampered, pub).valid, false);

  // 64 hex kohne HMAC formati kecmemelidir
  const parts = key.split(".");
  assert.equal(verifyLicenseOffline(`LIC.${parts[1]}.${"a".repeat(64)}`, pub).valid, false);
});

test("Imzali lease ve nonce yoxlamasi", () => {
  const pair = generateKeyPair();
  const priv = privateKeyFromHex(pair.privateKeyPkcs8Hex);
  const pub = publicKeyFromHex(pair.publicKeyHex);
  const licenseKey = "LIC.demo.sig";

  const lease = signLease(
    { licenseKey, domain: "example.com", host: "example.com", nonce: "abc123" },
    priv
  );

  assert.equal(
    verifyLease(lease.leaseB64, lease.leaseSig, pub, { licenseKey, host: "example.com", nonce: "abc123" }).valid,
    true
  );
  assert.equal(
    verifyLease(lease.leaseB64, lease.leaseSig, pub, { licenseKey, host: "example.com", nonce: "sehv" }).valid,
    false
  );
  assert.equal(
    verifyLease(lease.leaseB64, lease.leaseSig, pub, { licenseKey, host: "basqa.com", nonce: "abc123" }).valid,
    false
  );
});

test("SSRF qorumasi butun lokal ve daxili IP-leri bloklayir", () => {
  const blocked = [
    "http://localhost/hook",
    "http://127.0.0.1:8080/hook",
    "http://10.0.0.5/hook",
    "http://172.16.0.1/hook",
    "http://192.168.1.1/hook",
    "http://169.254.169.254/latest/meta-data/",
    "http://100.64.0.1/hook",
    "http://[::1]/hook",
    "http://2130706433/hook",
    "http://metadata.google.internal/computeMetadata/v1/",
    "https://user:pass@example.com/hook",
    "ftp://example.com/hook",
  ];
  for (const url of blocked) {
    assert.throws(() => sanitizeWebhookUrl(url), `Bloklanmali idi: ${url}`);
  }
  assert.equal(sanitizeWebhookUrl("https://hooks.example.com/shutkey"), "https://hooks.example.com/shutkey");
});

test("Production-da bos ve ya qisa admin sifresi ile acilmir", () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "shutkey-prod-"));
  try {
    assert.throws(() => createHubServer({ dataDir: tmpDir, nodeEnv: "production", adminPassword: "" }));
    assert.throws(() => createHubServer({ dataDir: tmpDir, nodeEnv: "production", adminPassword: "short" }));
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("CLI keygen -> issue -> verify -> inspect axini", () => {
  const cliPath = path.resolve("packages/cli/cli.js");
  const pair = JSON.parse(execFileSync(process.execPath, [cliPath, "keygen"], { encoding: "utf8" }));
  assert.equal(pair.publicKeyHex.length, 64);

  const key = execFileSync(
    process.execPath,
    [cliPath, "issue", "--private", pair.privateKeyPkcs8Hex, "--domain", "cli-test.az", "--days", "7"],
    { encoding: "utf8" }
  ).trim();
  assert.ok(key.startsWith("LIC."));

  const verified = JSON.parse(
    execFileSync(process.execPath, [cliPath, "verify", "--public", pair.publicKeyHex, "--key", key], {
      encoding: "utf8",
    })
  );
  assert.equal(verified.valid, true);
  assert.equal(verified.payload.domain, "cli-test.az");

  const inspected = JSON.parse(execFileSync(process.execPath, [cliPath, "inspect", key], { encoding: "utf8" }));
  assert.equal(inspected.ok, true);
});

test("Hub API: health, auth, webhook, redakte, revoke, audit, password deyisme, kill-switch", async () => {
  const receivedEvents = [];
  const hookServer = http.createServer((req, res) => {
    let raw = "";
    req.on("data", (c) => (raw += c));
    req.on("end", () => {
      receivedEvents.push({ event: req.headers["x-shutkey-event"], body: JSON.parse(raw || "{}") });
      res.writeHead(200);
      res.end("ok");
    });
  });
  await new Promise((r) => hookServer.listen(0, "127.0.0.1", r));
  const hookUrl = `http://127.0.0.1:${hookServer.address().port}/hook`;

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "shutkey-test-"));
  const { server, store } = createHubServer({
    dataDir: tmpDir,
    adminPassword: "strong-test-password",
    allowLocalHeartbeat: false,
    allowPrivateWebhooks: true,
    maxAlertsPerMinute: 2,
  });

  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const baseUrl = `http://127.0.0.1:${server.address().port}`;

  try {
    const health = await fetch(`${baseUrl}/api/health`);
    assert.equal(health.status, 200);
    assert.equal((await health.json()).ok, true);

    assert.equal((await fetch(`${baseUrl}/api/admin/licenses`)).status, 401);

    // Giris
    const login = await fetch(`${baseUrl}/api/admin/login`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ password: "strong-test-password" }),
    });
    assert.equal(login.status, 200);
    const { token } = await login.json();

    // CSRF ferqli Origin bloklanmalidir
    const csrf = await fetch(`${baseUrl}/api/admin/licenses`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${token}`,
        Origin: "https://evil.example",
      },
      body: JSON.stringify({ clientName: "Evil", domain: "evil.az" }),
    });
    assert.equal(csrf.status, 403);

    // Lisenziya yarat
    const createRes = await fetch(`${baseUrl}/api/admin/licenses`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${token}` },
      body: JSON.stringify({ clientName: "Demo", domain: "demo.az", durationDays: 30, webhookUrl: hookUrl }),
    });
    assert.equal(createRes.status, 201);
    const { license } = await createRes.json();

    const guard = createLicenseGuard({
      publicKeyHex: store.masterKey.publicKeyHex,
      hubUrl: baseUrl,
      licenseKey: license.key,
      host: "demo.az",
    });
    assert.equal((await guard.checkNow()).allowed, true);

    // allowedHosts redakte -> acar yeniden imzalanmalidir
    const editRes = await fetch(`${baseUrl}/api/admin/licenses/${license.id}`, {
      method: "PATCH",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${token}` },
      body: JSON.stringify({ action: "UPDATE", allowedHosts: "demo.az, api.demo.az" }),
    });
    const editData = await editRes.json();
    assert.equal(editData.resigned, true);
    assert.equal((await guard.checkNow()).allowed, false);

    const guard2 = createLicenseGuard({
      publicKeyHex: store.masterKey.publicKeyHex,
      hubUrl: baseUrl,
      licenseKey: editData.license.key,
      host: "api.demo.az",
    });
    assert.equal((await guard2.checkNow()).allowed, true);

    // Dayandir -> yeniden ac
    await fetch(`${baseUrl}/api/admin/licenses/${license.id}`, {
      method: "PATCH",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${token}` },
      body: JSON.stringify({ action: "TOGGLE" }),
    });
    assert.equal((await guard2.checkNow()).allowed, false);

    await fetch(`${baseUrl}/api/admin/licenses/${license.id}`, {
      method: "PATCH",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${token}` },
      body: JSON.stringify({ action: "TOGGLE" }),
    });
    assert.equal((await guard2.checkNow()).allowed, true);

    // Daimi REVOKE -> TOGGLE ve EXTEND kecmemelidir
    const revRes = await fetch(`${baseUrl}/api/admin/licenses/${license.id}`, {
      method: "PATCH",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${token}` },
      body: JSON.stringify({ action: "REVOKE" }),
    });
    assert.equal((await revRes.json()).license.status, "REVOKED");
    assert.equal((await guard2.checkNow()).allowed, false);

    const unrevoke = await fetch(`${baseUrl}/api/admin/licenses/${license.id}`, {
      method: "PATCH",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${token}` },
      body: JSON.stringify({ action: "TOGGLE" }),
    });
    assert.equal(unrevoke.status, 400);

    // Admin sifre deyisme
    const pwRes = await fetch(`${baseUrl}/api/admin/password`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${token}` },
      body: JSON.stringify({ currentPassword: "strong-test-password", newPassword: "new-password-456" }),
    });
    assert.equal(pwRes.status, 200);
    const oldLogin = await fetch(`${baseUrl}/api/admin/login`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ password: "strong-test-password" }),
    });
    assert.equal(oldLogin.status, 401);
    const newLogin = await fetch(`${baseUrl}/api/admin/login`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ password: "new-password-456" }),
    });
    assert.equal(newLogin.status, 200);

    // Audit loq dolu olmalidir
    const auditRes = await fetch(`${baseUrl}/api/admin/audit`, {
      headers: { Authorization: `Bearer ${token}` },
    });
    const auditData = await auditRes.json();
    assert.ok(auditData.logs.some((x) => x.action === "license_revoked"));
    assert.ok(auditData.logs.some((x) => x.action === "password_changed"));

    // Qlobal /api/alert limiti (2/deq)
    await fetch(`${baseUrl}/api/alert`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ host: "a.com" }) });
    await fetch(`${baseUrl}/api/alert`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ host: "b.com" }) });
    const limited = await fetch(`${baseUrl}/api/alert`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ host: "c.com" }) });
    assert.equal(limited.status, 429);

    await new Promise((r) => setTimeout(r, 150));
    const names = receivedEvents.map((e) => e.event);
    assert.ok(names.includes("license.created"));
    assert.ok(names.includes("license.updated"));
    assert.ok(names.includes("license.revoked"));
  } finally {
    await new Promise((resolve) => server.close(resolve));
    await new Promise((resolve) => hookServer.close(resolve));
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("X-Forwarded-For saxta IP ile login lockout kecilmemelidir", async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "shutkey-xff-"));
  const { server } = createHubServer({
    dataDir: tmpDir,
    adminPassword: "real-password-123",
    trustProxy: false,
  });
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  const baseUrl = `http://127.0.0.1:${server.address().port}`;
  try {
    for (let i = 0; i < 3; i++) {
      const r = await fetch(`${baseUrl}/api/admin/login`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-Forwarded-For": `203.0.113.${i + 10}`,
        },
        body: JSON.stringify({ password: "wrong" }),
      });
      assert.equal(r.status, 401);
    }
    const locked = await fetch(`${baseUrl}/api/admin/login`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-Forwarded-For": "203.0.113.99",
      },
      body: JSON.stringify({ password: "real-password-123" }),
    });
    assert.equal(locked.status, 429);
  } finally {
    await new Promise((r) => server.close(r));
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("CLI pack mexfi fayllari oturur, SDK elave edir ve JS minify edir", () => {
  const cliPath = path.resolve("packages/cli/cli.js");
  const srcDir = fs.mkdtempSync(path.join(os.tmpdir(), "shutkey-pack-src-"));
  const outDir = path.join(os.tmpdir(), `shutkey-pack-out-${Date.now()}`);
  try {
    fs.writeFileSync(path.join(srcDir, ".env"), "SECRET=123\n", "utf8");
    fs.writeFileSync(
      path.join(srcDir, "app.js"),
      "// gizli serh\nconst msg = 'http://example.com'; /* blok */\nconsole.log(msg);\n",
      "utf8"
    );
    const out = JSON.parse(
      execFileSync(process.execPath, [cliPath, "pack", "--src", srcDir, "--out", outDir, "--minify"], {
        encoding: "utf8",
      })
    );
    assert.equal(out.ok, true);
    assert.equal(fs.existsSync(path.join(outDir, ".env")), false);
    assert.equal(fs.existsSync(path.join(outDir, "shutkey-sdk/sdk/index.js")), true);
    assert.equal(fs.existsSync(path.join(outDir, "shutkey-sdk/core/crypto.js")), true);
    assert.equal(fs.existsSync(path.join(outDir, "SHUTKEY_PACK.json")), true);
    const packedJs = fs.readFileSync(path.join(outDir, "app.js"), "utf8");
    assert.ok(!packedJs.includes("gizli serh"));
    assert.ok(packedJs.includes("http://example.com"));
  } finally {
    fs.rmSync(srcDir, { recursive: true, force: true });
    fs.rmSync(outDir, { recursive: true, force: true });
  }
});
