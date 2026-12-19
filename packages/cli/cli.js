#!/usr/bin/env node
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { execFileSync } from "node:child_process";
import {
  generateKeyPair,
  parseLicense,
  privateKeyFromHex,
  publicKeyFromHex,
  signLicense,
  verifyLicenseOffline,
} from "../core/crypto.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, "../..");
const [, , cmd, ...args] = process.argv;

const PACK_SKIP_DIRS = new Set([".git", "node_modules", "data", ".next", "dist", "coverage"]);
const PACK_SKIP_FILES = new Set([".env", ".env.local", ".env.production", "master_key.json"]);

function hasFlag(name) {
  return args.includes(`--${name}`);
}

// String-safe sade comment/bosluq temizleme (zero-dependency)
function minifyJsBasic(source) {
  const out = [];
  let i = 0;
  const n = source.length;
  while (i < n) {
    const ch = source[i];
    const next = source[i + 1];
    if (ch === "'" || ch === '"' || ch === "`") {
      const quote = ch;
      out.push(ch);
      i += 1;
      while (i < n) {
        const c = source[i];
        out.push(c);
        if (c === "\\" && i + 1 < n) {
          out.push(source[i + 1]);
          i += 2;
          continue;
        }
        i += 1;
        if (c === quote) break;
      }
      continue;
    }
    if (ch === "/" && next === "/") {
      while (i < n && source[i] !== "\n") i += 1;
      continue;
    }
    if (ch === "/" && next === "*") {
      i += 2;
      while (i < n && !(source[i] === "*" && source[i + 1] === "/")) i += 1;
      i += 2;
      continue;
    }
    out.push(ch);
    i += 1;
  }
  return out
    .join("")
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter(Boolean)
    .join("\n");
}

function copyFilteredDir(srcDir, dstDir, { minify = false, stats }) {
  fs.mkdirSync(dstDir, { recursive: true });
  for (const entry of fs.readdirSync(srcDir, { withFileTypes: true })) {
    const name = entry.name;
    if (entry.isDirectory()) {
      if (PACK_SKIP_DIRS.has(name)) continue;
      copyFilteredDir(path.join(srcDir, name), path.join(dstDir, name), { minify, stats });
      continue;
    }
    if (PACK_SKIP_FILES.has(name) || name.endsWith(".sqlite") || name.endsWith(".log") || name.endsWith(".db")) {
      stats.skipped += 1;
      continue;
    }
    const from = path.join(srcDir, name);
    const to = path.join(dstDir, name);
    if (minify && (name.endsWith(".js") || name.endsWith(".mjs"))) {
      const cleaned = minifyJsBasic(fs.readFileSync(from, "utf8"));
      fs.writeFileSync(to, cleaned, "utf8");
      stats.minified += 1;
    } else {
      fs.copyFileSync(from, to);
    }
    stats.copied += 1;
  }
}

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
} else if (cmd === "pack") {
  const srcArg = getFlag("src");
  const outArg = getFlag("out");
  const minify = hasFlag("minify") || hasFlag("obfuscate");
  const strong = hasFlag("strong");

  if (!srcArg || !outArg) {
    console.error("Istifade: node packages/cli/cli.js pack --src <layihe-qovlugu> --out <cixis-qovlugu> [--minify] [--strong]");
    process.exit(1);
  }

  const srcDir = path.resolve(srcArg);
  const outDir = path.resolve(outArg);
  if (!fs.existsSync(srcDir) || !fs.statSync(srcDir).isDirectory()) {
    console.error(`Qovluq tapilmadi: ${srcDir}`);
    process.exit(1);
  }
  if (outDir === srcDir || outDir.startsWith(srcDir + path.sep)) {
    console.error("Cixis qovlugu layihe qovlugunun icinde ola bilmez.");
    process.exit(1);
  }

  const stats = { copied: 0, skipped: 0, minified: 0, strongObfuscated: false };
  fs.rmSync(outDir, { recursive: true, force: true });
  copyFilteredDir(srcDir, outDir, { minify, stats });

  // Shut Key SDK + core qovluqlarini tehvil paketine elave edirik
  const sdkDst = path.join(outDir, "shutkey-sdk");
  copyFilteredDir(path.join(repoRoot, "packages/sdk"), path.join(sdkDst, "sdk"), { minify, stats });
  copyFilteredDir(path.join(repoRoot, "packages/core"), path.join(sdkDst, "core"), { minify, stats });

  if (strong) {
    try {
      execFileSync(
        process.platform === "win32" ? "npx.cmd" : "npx",
        [
          "--yes",
          "javascript-obfuscator",
          outDir,
          "--output",
          outDir,
          "--compact",
          "true",
          "--control-flow-flattening",
          "true",
          "--string-array",
          "true",
          "--exclude",
          "node_modules",
        ],
        { stdio: "inherit" }
      );
      stats.strongObfuscated = true;
    } catch {
      console.warn("Xeberdarliq: javascript-obfuscator ise dusmedi, sade minify ile davam edildi.");
    }
  }

  const manifest = {
    packedAt: new Date().toISOString(),
    source: path.basename(srcDir),
    sdkPath: "./shutkey-sdk/sdk/index.js",
    minify,
    ...stats,
  };
  fs.writeFileSync(path.join(outDir, "SHUTKEY_PACK.json"), JSON.stringify(manifest, null, 2), "utf8");
  console.log(JSON.stringify({ ok: true, outDir, ...manifest }, null, 2));
} else {
  console.log(`shutkey CLI

Komandalar:
  keygen                                            Yeni Ed25519 acar cutu yaradir
  issue --private <hex> --domain <dom>              Yeni imzali lisenziya acari cixarir
  verify --public <hex> --key <LIC...>              Acari oflayn yoxlayir
  inspect <LIC...>                                  Acarin icindeki melumati gosterir
  pack --src <dir> --out <dir> [--minify|--strong]  Layihəni SDK ile paketleyir (.env/.git oturulur)`);
}
