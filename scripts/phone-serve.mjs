// phone-serve.mjs — serve site/ over HTTPS on the LAN so a real phone can run the
// animated-QR scan (getUserMedia needs a secure context; a phone hitting the
// laptop's LAN IP is NOT localhost, so plain http won't grant the camera).
//
// Zero-dep: Node's built-in https + a throwaway self-signed cert made with the
// system openssl, SAN'd for localhost + every detected LAN IPv4 so the phone can
// reach it by IP. Nothing is committed; the cert lives under the OS temp dir.
//
// Run:  node scripts/phone-serve.mjs        (or: npm run phone-serve)
//   1. It prints an https://<lan-ip>:8443 URL.
//   2. On the LAPTOP open that URL → setup/pair.html, paste a `kf pollen -o -`
//      grain into "Your grain", switch to the Animated QR tab, press Play.
//   3. On the PHONE open the SAME URL, accept the self-signed-cert warning once,
//      switch to Animated QR, Start camera, point it at the laptop screen.
//   4. Watch the bar fill → the peer panel + fingerprint appear. Confirm the
//      fingerprint equals the laptop's identity fingerprint.
//
// If the phone misses frames on a cheap camera, slow the sender: bump the 200 ms
// interval in setup/pair.html's qrStart(), or lower chunkChars in qr-transport.mjs
// (smaller, denser-packed QR → more frames but each easier to read).

import { createServer } from "node:https";
import { readFile } from "node:fs/promises";
import { readFileSync, existsSync, mkdirSync, writeFileSync } from "node:fs";
import { join, extname, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { execFileSync } from "node:child_process";
import { tmpdir, networkInterfaces } from "node:os";

const HERE = dirname(fileURLToPath(import.meta.url));
const SITE = join(HERE, "..", "site");
const PORT = Number(process.env.PORT) || 8443;

// --- detected LAN IPv4 addresses (for the cert SANs + the printed URL) ------
const lanIPs = [];
for (const addrs of Object.values(networkInterfaces()))
  for (const a of addrs) if (a.family === "IPv4" && !a.internal) lanIPs.push(a.address);

// --- self-signed cert, cached in the temp dir, SAN'd for localhost + LAN IPs -
const CERTDIR = join(tmpdir(), "kf-phone-serve");
const KEY = join(CERTDIR, "key.pem"), CRT = join(CERTDIR, "cert.pem");
function ensureCert() {
  const sans = ["DNS:localhost", "IP:127.0.0.1", ...lanIPs.map((ip) => `IP:${ip}`)].join(",");
  // regenerate if missing OR the SAN set changed (laptop moved networks).
  const sanFile = join(CERTDIR, "sans.txt");
  if (existsSync(CRT) && existsSync(KEY) && existsSync(sanFile) && readFileSync(sanFile, "utf8") === sans) return;
  mkdirSync(CERTDIR, { recursive: true });
  execFileSync("openssl", [
    "req", "-x509", "-newkey", "rsa:2048", "-nodes",
    "-keyout", KEY, "-out", CRT, "-days", "30",
    "-subj", "/CN=KEYflower phone-serve",
    "-addext", `subjectAltName=${sans}`,
  ], { stdio: "ignore" });
  writeFileSync(sanFile, sans);
  console.log(`cert: self-signed, SAN ${sans} (30-day, ${CERTDIR})`);
}
ensureCert();

// --- static server for site/ (correct MIME; .mjs MUST be text/javascript) ---
const MIME = { ".html": "text/html", ".mjs": "text/javascript", ".js": "text/javascript",
  ".css": "text/css", ".json": "application/json", ".svg": "image/svg+xml", ".ico": "image/x-icon" };
const server = createServer({ key: readFileSync(KEY), cert: readFileSync(CRT) }, async (req, res) => {
  const url = decodeURIComponent(req.url.split("?")[0]);
  const file = join(SITE, url === "/" ? "setup/pair.html" : url);
  if (!file.startsWith(SITE)) { res.writeHead(403); res.end("no"); return; }   // path-traversal guard
  try {
    const buf = await readFile(file);
    res.writeHead(200, { "content-type": MIME[extname(file)] || "application/octet-stream" });
    res.end(buf);
  } catch { res.writeHead(404); res.end("not found"); }
});

server.listen(PORT, "0.0.0.0", () => {
  console.log(`\nKEYflower phone-serve — https on 0.0.0.0:${PORT}`);
  console.log("Open on your PHONE (accept the cert warning once):");
  if (lanIPs.length) for (const ip of lanIPs) console.log(`    https://${ip}:${PORT}/setup/pair.html`);
  else console.log("    (no LAN IP found — connect the laptop to wifi)");
  console.log(`Laptop (sender): https://localhost:${PORT}/setup/pair.html`);
  console.log("\nLaptop: paste a `kf pollen -o -` grain → Animated QR tab → Play.");
  console.log("Phone:  Animated QR tab → Start camera → point at the laptop.  Ctrl-C to stop.\n");
});
