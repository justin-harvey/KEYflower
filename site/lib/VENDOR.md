# Vendored libraries (`site/lib/`)

These are committed into the repo on purpose. The QR transport on
`pollinate.html` must work **offline / air-gapped** — that is the whole reason QR
exists alongside Bluetooth — so nothing is loaded from a CDN at runtime. The
`keyflower` npm package itself stays **zero runtime dependency**: these files are
static site assets, not npm deps, and ship only to the browser page.

| File | Upstream | Version | License | SHA-256 |
|------|----------|---------|---------|---------|
| `qrcode.mjs` | [qrcode-generator](https://www.npmjs.com/package/qrcode-generator) (Kazuhiko Arase) | 2.0.4 | MIT | `ea91d7118a5395289170da848b7c6758b996163bfbccf312591ab65a4911b7c0` |
| `jsQR.js` | [jsQR](https://www.npmjs.com/package/jsqr) | 1.4.0 | Apache-2.0 (see `LICENSE-jsQR`) | `bc40c8a15196236b2314db0856f72ca0b49980cd5413b8c852a7349f5fee0859` |

- `qrcode.mjs` — the QR **encoder** (ES module, `export default qrcode`). Used to
  render each animated frame. qrcode-generator@2.0.4 declares MIT in its
  `package.json` and ships no `LICENSE` file of its own; MIT text:
  <https://github.com/kazuhikoarase/qrcode-generator/blob/master/LICENSE>.
- `jsQR.js` — the QR **decoder** (UMD; sets `window.jsQR`). Pure JS, so camera
  scanning works everywhere a `<canvas>` does, including iOS Safari — not only on
  browsers with the native `BarcodeDetector`.

To re-fetch and verify:

```sh
npm pack qrcode-generator@2.0.4 jsqr@1.4.0
# extract, copy dist/qrcode.mjs and dist/jsQR.js here, then:
sha256sum qrcode.mjs jsQR.js   # must match the table above
```

The KEYflower-authored glue (chunking protocol, gzip via the native
`CompressionStream`, camera loop) lives in `qr-transport.mjs`, which is ours and
carries no third-party code.
