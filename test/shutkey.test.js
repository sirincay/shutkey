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
    verifyLease(lease.leaseB64, lease.leaseSig, pub, {
      licenseKey,
      host: "example.com",
      nonce: "abc123",
    }).valid,
    true
  );

  assert.equal(
    verifyLease(lease.leaseB64, lease.leaseSig, pub, {
      licenseKey,
      host: "example.com",
      nonce: "sehv-nonce",
    }).valid,
    false
  );

  assert.equal(
    verifyLease(lease.leaseB64, lease.leaseSig, pub, {
      licenseKey,
      host: "basqa.com",
      nonce: "abc123",
    }).valid,
    false
  );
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

test("Hub API: health, auth, SSRF qoruma, webhook, redakte, kill-switch ve acilma", async () => {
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
  });

  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const baseUrl = `http://127.0.0.1:${server.address().port}`;

  try {
    // Health endpoint-i islemelidir
    const health = await fetch(`${baseUrl}/api/health`);
    assert.equal(health.status, 200);
    assert.equal((await health.json()).ok, true);

    // Girissiz admin endpoint-i 401 vermelidir
    const unauth = await fetch(`${baseUrl}/api/admin/licenses`);
    assert.equal(unauth.status, 401);

    // Duz sifre ile giris
    const login = await fetch(`${baseUrl}/api/admin/login`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ password: "strong-test-password" }),
    });
    assert.equal(login.status, 200);
    const { token } = await login.json();
    assert.ok(token.startsWith("ls."));

    // Metadata SSRF webhook bloklanmalidir
    const badHook = await fetch(`${baseUrl}/api/admin/licenses`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${token}` },
      body: JSON.stringify({
        clientName: "BadHook",
        domain: "bad.az",
        webhookUrl: "http://169.254.169.254/latest/meta-data/",
      }),
    });
    assert.equal(badHook.status, 400);

    // Yeni lisenziya yarat (webhook ile)
    const createRes = await fetch(`${baseUrl}/api/admin/licenses`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${token}` },
      body: JSON.stringify({
        clientName: "Demo",
        domain: "demo.az",
        durationDays: 30,
        webhookUrl: hookUrl,
      }),
    });
    assert.equal(createRes.status, 201);
    const { license } = await createRes.json();

    // SDK ile yoxla (aktiv olmalidir)
    const guard = createLicenseGuard({
      publicKeyHex: store.masterKey.publicKeyHex,
      hubUrl: baseUrl,
      licenseKey: license.key,
      host: "demo.az",
    });

    const first = await guard.checkNow();
    assert.equal(first.allowed, true);
    assert.equal(guard.isLocked(), false);

    // allowedHosts redakte et -> acar yeniden imzalanmalidir
    const editRes = await fetch(`${baseUrl}/api/admin/licenses/${license.id}`, {
      method: "PATCH",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${token}` },
      body: JSON.stringify({ action: "UPDATE", allowedHosts: "demo.az, api.demo.az" }),
    });
    assert.equal(editRes.status, 200);
    const editData = await editRes.json();
    assert.equal(editData.resigned, true);
    assert.notEqual(editData.license.key, license.key);
    assert.deepEqual(editData.license.allowedHosts, ["demo.az", "api.demo.az"]);

    // Kohne acar artiq bazada tapilmadigi ucun bloklanmalidir
    const stale = await guard.checkNow();
    assert.equal(stale.allowed, false);

    // Yeni acarla yeni host (api.demo.az) kecmelidir
    const guard2 = createLicenseGuard({
      publicKeyHex: store.masterKey.publicKeyHex,
      hubUrl: baseUrl,
      licenseKey: editData.license.key,
      host: "api.demo.az",
    });
    assert.equal((await guard2.checkNow()).allowed, true);

    // Merkezden dayandir -> bloklanmalidir
    await fetch(`${baseUrl}/api/admin/licenses/${license.id}`, {
      method: "PATCH",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${token}` },
      body: JSON.stringify({ action: "TOGGLE" }),
    });
    assert.equal((await guard2.checkNow()).allowed, false);
    assert.equal(guard2.isLocked(), true);

    // Stats yoxlamasi
    const listRes = await fetch(`${baseUrl}/api/admin/licenses`, {
      headers: { Authorization: `Bearer ${token}` },
    });
    const listData = await listRes.json();
    assert.equal(listData.stats.total, 1);
    assert.equal(listData.stats.suspended, 1);
    assert.ok(listData.stats.tamperEvents >= 1);

    // Yeniden ac -> acilmalidir
    await fetch(`${baseUrl}/api/admin/licenses/${license.id}`, {
      method: "PATCH",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${token}` },
      body: JSON.stringify({ action: "TOGGLE" }),
    });
    assert.equal((await guard2.checkNow()).allowed, true);

    // Webhook hadiseleri catmis olmalidir
    await new Promise((r) => setTimeout(r, 150));
    const names = receivedEvents.map((e) => e.event);
    assert.ok(names.includes("license.created"));
    assert.ok(names.includes("license.updated"));
    assert.ok(names.includes("license.status_changed"));
  } finally {
    await new Promise((resolve) => server.close(resolve));
    await new Promise((resolve) => hookServer.close(resolve));
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("Admin login: 3 sehv cehdden sonra 429 lockout", async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "shutkey-lock-"));
  const { server } = createHubServer({
    dataDir: tmpDir,
    adminPassword: "real-password-123",
  });
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  const baseUrl = `http://127.0.0.1:${server.address().port}`;
  try {
    for (let i = 0; i < 3; i++) {
      const r = await fetch(`${baseUrl}/api/admin/login`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ password: "wrong" }),
      });
      assert.equal(r.status, 401);
    }
    const locked = await fetch(`${baseUrl}/api/admin/login`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ password: "real-password-123" }),
    });
    assert.equal(locked.status, 429);
  } finally {
    await new Promise((r) => server.close(r));
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
