#!/usr/bin/env node
// KEYflower release signing — ML-DSA-87 (CNSA 2.0) signatures over release files.
//
//   node scripts/release.mjs keygen --key PRIVATE.key [--pub keys/release.pub]
//   node scripts/release.mjs sign   <file> --key PRIVATE.key      → <file>.sig
//   node scripts/release.mjs verify <file> [--pub keys/release.pub] [--sig <file>.sig]
//
// NSA's Dec 2026 guidance puts quantum-resistant software/firmware signatures
// first. This signs a release artifact (e.g. the `npm pack` tarball or a
// `git archive` of a tag) so users can check it came from the project key.
//
// What gets signed: the text "keyflower/v2/release\n<SHA-384 hex of the file>".
// The .sig file is JSON { suite, digest, sig } — `digest` is informational; the
// verifier recomputes it from the file and checks the signature over it.
//
// KEY HANDLING: the private key is written mode 0600 and never belongs in the
// repo (keygen refuses a path inside it). Keep it offline or in an HSM; commit
// only the public key. This script cannot do that part for you.

import "../src/guard.mjs";
import { readFileSync, writeFileSync, existsSync, mkdirSync } from "node:fs";
import { resolve, dirname, relative, isAbsolute } from "node:path";
import { fileURLToPath } from "node:url";
import {
  suite as getSuite, CURRENT, digest, identityKeypair, signWire, verifyWire, fingerprint,
} from "../src/suite.mjs";

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const DEFAULT_PUB = resolve(ROOT, "keys", "release.pub");
const s = getSuite(CURRENT);
const PURPOSE = `${s.domain}/release`;

const die = (m) => { console.error(`release: ${m}`); process.exit(1); };

function parse(argv) {
  const opts = {}, pos = [];
  for (let i = 0; i < argv.length; i++) {
    if (argv[i].startsWith("--")) opts[argv[i].slice(2)] = argv[++i];
    else pos.push(argv[i]);
  }
  return { opts, pos };
}

const insideRepo = (p) => { const r = relative(ROOT, resolve(p)); return !r.startsWith("..") && !isAbsolute(r); };
const fileDigest = (file) => digest(s, readFileSync(file)).toString("hex");
const message = (hexDigest) => Buffer.from(`${PURPOSE}\n${hexDigest}`, "utf8");

const [cmd, ...rest] = process.argv.slice(2);
const { opts, pos } = parse(rest);

switch (cmd) {
  case "keygen": {
    if (!opts.key) die("keygen needs --key <private key path, outside the repo>");
    if (insideRepo(opts.key) && !opts["allow-inside-repo"]) die("refusing to write a private key inside the repository");
    if (existsSync(opts.key)) die(`${opts.key} already exists`);
    const pubPath = opts.pub ?? DEFAULT_PUB;
    const id = identityKeypair(s);
    mkdirSync(dirname(resolve(opts.key)), { recursive: true });
    writeFileSync(opts.key, JSON.stringify({ suite: s.id, priv: id.priv }) + "\n", { mode: 0o600 });
    mkdirSync(dirname(resolve(pubPath)), { recursive: true });
    writeFileSync(pubPath, JSON.stringify({ suite: s.id, pub: id.pub }) + "\n");
    console.log(`private key → ${opts.key} (mode 0600; keep it offline)\npublic key  → ${pubPath} (commit this)\nfingerprint: ${fingerprint(s, id.pub)}`);
    break;
  }
  case "sign": {
    const file = pos[0]; if (!file) die("sign needs a file");
    if (!opts.key) die("sign needs --key <private key>");
    const key = JSON.parse(readFileSync(opts.key, "utf8"));
    if (key.suite !== s.id) die(`key is suite v${key.suite}, expected v${s.id}`);
    const d = fileDigest(file);
    const out = opts.out ?? `${file}.sig`;
    writeFileSync(out, JSON.stringify({ suite: s.id, digest: d, sig: signWire(s, key.priv, message(d)) }) + "\n");
    console.log(`signed ${file} → ${out}`);
    break;
  }
  case "verify": {
    const file = pos[0]; if (!file) die("verify needs a file");
    const pubPath = opts.pub ?? DEFAULT_PUB;
    if (!existsSync(pubPath)) die(`no public key at ${pubPath}`);
    const pub = JSON.parse(readFileSync(pubPath, "utf8"));
    const sig = JSON.parse(readFileSync(opts.sig ?? `${file}.sig`, "utf8"));
    if (pub.suite !== s.id || sig.suite !== s.id) die("suite mismatch between key, signature and this build");
    const d = fileDigest(file);
    if (!verifyWire(s, pub.pub, message(d), sig.sig)) die(`BAD SIGNATURE for ${file}`);
    console.log(`OK: ${file} is signed by ${fingerprint(s, pub.pub)}`);
    break;
  }
  default:
    die("usage: release.mjs keygen|sign|verify (see the header of scripts/release.mjs)");
}
