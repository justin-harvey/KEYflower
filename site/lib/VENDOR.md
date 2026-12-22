# Vendored libraries (`site/lib/`)

These are committed into the repo on purpose. The transports on `setup/pair.html`
(animated QR, GGwave acoustic) must work **offline / air-gapped** — that is the
whole reason they exist alongside the network paths — so nothing is loaded from a
CDN at runtime. The `keyflower` npm package itself stays **zero runtime
dependency**: these files are static site assets, not npm deps, and ship only to the
browser page.

| File | Upstream | Version | License | SHA-256 |
|------|----------|---------|---------|---------|
| `qrcode.mjs` | [qrcode-generator](https://www.npmjs.com/package/qrcode-generator) (Kazuhiko Arase) | 2.0.4 | MIT | `ea91d7118a5395289170da848b7c6758b996163bfbccf312591ab65a4911b7c0` |
| `jsQR.js` | [jsQR](https://www.npmjs.com/package/jsqr) | 1.4.0 | Apache-2.0 (see `LICENSE-jsQR`) | `bc40c8a15196236b2314db0856f72ca0b49980cd5413b8c852a7349f5fee0859` |
| `ggwave.js` | [ggwave](https://www.npmjs.com/package/ggwave) (Georgi Gerganov) | 0.4.0 | MIT | `f3792b5c185345a35a935ca68a5064b97f979d13fbba0062ff16f6b3b31a6113` |

- `qrcode.mjs` — the QR **encoder** (ES module, `export default qrcode`). Used to
  render each animated frame. qrcode-generator@2.0.4 declares MIT in its
  `package.json` and ships no `LICENSE` file of its own; MIT text:
  <https://github.com/kazuhikoarase/qrcode-generator/blob/master/LICENSE>.
- `jsQR.js` — the QR **decoder** (UMD; sets `window.jsQR`). Pure JS, so camera
  scanning works everywhere a `<canvas>` does, including iOS Safari — not only on
  browsers with the native `BarcodeDetector`.
- `ggwave.js` — the GGwave **data-over-sound** codec (MFSK + Reed-Solomon), an
  Emscripten MODULARIZE single-file build: the WASM is embedded as a base64 data URI
  inside the JS (no separate `.wasm` fetch), and loading it as a classic
  `<script>` sets the global `ggwave_factory` (it also exports CommonJS/AMD, so the
  same file runs under Node). The acoustic transport on `setup/pair.html` encodes each
  fountain droplet (≤140 bytes) to a waveform and decodes the microphone stream back
  to droplet bytes; GGwave's own Reed-Solomon guards each burst, the fountain core
  (`fountain.mjs`) makes the stream rateless, and the grain's ML-DSA-87 signature +
  fingerprint confirm secure the content — exactly as for QR.

To re-fetch and verify:

```sh
npm pack qrcode-generator@2.0.4 jsqr@1.4.0 ggwave@0.4.0
# extract, copy dist/qrcode.mjs, dist/jsQR.js and ggwave's ggwave.js here, then:
sha256sum qrcode.mjs jsQR.js ggwave.js   # must match the table above
```

The KEYflower-authored glue — the shared LT fountain codec, gzip wire codec via
native `CompressionStream`, QR/WebRTC/SDP-over-QR/GGwave skins, camera loop, and
audio wiring — lives in `fountain.mjs`, `wire-codec.mjs`, `qr-transport.mjs`,
`qr-fountain.mjs`, `webrtc-transport.mjs`, `sdp-qr.mjs`, and
`audio-transport.mjs`, which are ours and carry no third-party code.
