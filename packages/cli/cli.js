#!/usr/bin/env node
import {
  generateKeyPair,
  parseLicense,
  privateKeyFromHex,
  publicKeyFromHex,
  signLicense,
  verifyLicenseOffline,
} from "../core/crypto.js";

const [, , cmd, ...args] = process.argv;

function getFlag(name, fallback = "") {
  const idx = args.indexOf(`--${name}`);
  if (idx === -1 || idx + 1 >= args.length) return fallback;
  return args[idx + 1];
}

if (cmd === "keygen") {
  // Yeni Ed25519 acar cutu cixarir
  const pair = generateKeyPair();
  console.log(JSON.stringify(pair, null, 2));
} else if (cmd === "issue") {
  const privHex = getFlag("private") || process.env.HUB_PRIVATE_KEY_HEX;
  const domain = getFlag("domain");
  const client = getFlag("client", domain);
  const days = Number(getFlag("days", "30"));
  const tier = getFlag("tier", "PRO");
  const hosts = getFlag("hosts", "");

  if (!privHex || !domain) {
    console.error("Istifade: node packages/cli/cli.js issue --private <hex> --domain example.com [--client Ad] [--days 30] [--hosts a.com,b.com]");
    process.exit(1);
  }

  const allowedHosts = [domain, ...hosts.split(",").map((s) => s.trim()).filter(Boolean)];
  const expiresAt =
    days === -1 || days >= 36500
      ? "2099-12-31T23:59:59.999Z"
      : new Date(Date.now() + Math.max(1, days) * 86_400_000).toISOString();

  const key = signLicense(
    { client, domain, tier, allowedHosts, issuedAt: new Date().toISOString(), expiresAt },
    privateKeyFromHex(privHex)
  );
  console.log(key);
} else if (cmd === "verify") {
  const pubHex = getFlag("public");
  const key = getFlag("key");
  if (!pubHex || !key) {
    console.error("Istifade: node packages/cli/cli.js verify --public <hex> --key LIC....");
    process.exit(1);
  }
  const res = verifyLicenseOffline(key, publicKeyFromHex(pubHex));
  console.log(JSON.stringify(res, null, 2));
  process.exit(res.valid ? 0 : 1);
} else if (cmd === "inspect") {
  const key = args[0] || getFlag("key");
  if (!key) {
    console.error("Istifade: node packages/cli/cli.js inspect LIC....");
    process.exit(1);
  }
  console.log(JSON.stringify(parseLicense(key), null, 2));
} else {
  console.log(`shutkey CLI

Komandalar:
  keygen                                   Yeni Ed25519 acar cutu yaradir
  issue --private <hex> --domain <dom>     Yeni imzali lisenziya acari cixarir
  verify --public <hex> --key <LIC...>     Acari oflayn yoxlayir
  inspect <LIC...>                         Acarin icindeki melumati gosterir`);
}
