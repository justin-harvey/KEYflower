# Pollination transports (`site/lib/`)

How a ~23 KB pollen grain crosses the gap between two devices on `setup/pair.html`.
This is the architecture note; `VENDOR.md` is the provenance/shasum record for the
third-party libraries the transports lean on.

## The one idea

Pollen exchange is **transport-independent by design**. There is no Diffie-Hellman
and no key agreement over the wire: each side exports a signed grain, the other side
imports it, and the shared root is derived locally in the `kf` CLI. A transport never
has to be trusted to keep the grain **intact**, because two checks live *above* every
transport:

1. the grain's **ML-DSA-87 signature** (suite v2), and
2. the **out-of-band fingerprint** the two people read to each other and confirm on
   the page before anyone derives a root.

Together they stop a swapped or altered grain. What they do not do is keep the grains
**private**. The shared root is derived from the two grains alone
(`deriveSharedRoot` in `keyflower.mjs`), so anyone who records **both** grains in
transit can derive the same root, and with it the shared storage key that files
sealed after pairing use. Chat, tunnel and migration sessions are safer: they fold a
fresh ML-KEM-1024 secret on top of the root, so a recorded pair of grains does not
open them. That is why the CLI writes pollen `0600` and why pollen never crosses the
internet (online agents use `kf pair` instead).

So pick a transport by what the two devices can physically do, and keep its range
private: QR codes can be filmed, sound can be recorded by any microphone in earshot,
and a paste is only as private as the path it takes. Swapping QR for WebRTC for sound
changes nothing about the signature and fingerprint checks.

## Layers

```
   grain JSON  (~23 KB: genome + ML-DSA-87 pubkey + signature)
        │
        │  gzip            ── wire-codec.mjs  (native CompressionStream, ~14.7 KB)
        ▼
   gzipped bytes
        │
        │  fountain code   ── fountain.mjs    (LT rateless codec, endless droplets)
        ▼
   opaque droplets  (20-byte header {magic,ver,K,blockSize,len,crc32,seed} + symbol)
        │
        │  transport skin  ── one of the files below
        ▼
   QR frames / datachannel chunks / acoustic bursts
```

- **`wire-codec.mjs`**: gzip/gunzip (native, no dep) + a byte-faithful base64. Shared
  so the skins can't drift on the parts that must agree. Pure; round-trips under Node.
- **`fountain.mjs`**: a pure Luby-Transform rateless codec. The sender emits an
  endless stream of seeded droplets (each the XOR of a random block subset); the
  receiver peels the whole payload once it has collected **any** ~K·(1+ε) droplets, not
  specific ones. That is the property every lossy transport needs: a dropped QR frame,
  a lost acoustic burst, or a late joiner never stalls the set. A CRC-32 of the whole
  payload is the stop/reassembly guard; per-packet integrity is each transport's own
  job (QR's ECC, GGwave's Reed-Solomon, WebRTC's reliable datachannel).

Everything above the skin layer is pure (no DOM, no vendored code), so it all
round-trips headlessly under Node (see `test/fountain.mjs`, `test/qr-fountain.mjs`,
`test/audio-transport.mjs`).

## The transports

| Transport | Skin | Carries a droplet as | Device needs | Speed |
|-----------|------|----------------------|--------------|-------|
| Paste / file | none (grain pasted directly) | n/a, the whole grain as text | any way to copy ~23 KB across | instant |
| Animated QR | `qr-fountain.mjs` | `KF2F:<base64>` QR frame, blockSize 580 | screen + camera | seconds |
| WebRTC · LAN | `webrtc-transport.mjs` + `sdp-qr.mjs` | binary chunk (<16 KB) over a reliable datachannel | shared LAN + one paste or SDP QR scan each way | near-instant |
| Acoustic · air-gap | `audio-transport.mjs` | raw 140-byte burst over GGwave, blockSize 120 | speaker + mic, quiet room | ~15 B/s (minutes/grain) |

### Paste / file
The floor under everything else, and the only one not fountain-coded: the grain is
small enough to move as text when you already have a channel (AirDrop, chat, USB).
Always available.

### Animated QR: `qr-fountain.mjs`
gzip the grain, fountain-code it, render an endless stream of droplets as QR codes
(frame = `KF2F:<base64 droplet>`). blockSize 580 ⇒ ~800 base64 chars/frame, the proven
readable density (≈ QR version 24 at ECC-L). Receiver scans with vendored **jsQR**
(pure JS, so it works on iOS Safari, not only browsers with `BarcodeDetector`) and
feeds frames to `createFountainReassembler`. The older *indexed* path
(`qr-transport.mjs`, `KF2Q:<seq>:<total>`) is kept as a documented fallback but the
fountain path is what the page ships, so a permanently-missed frame no longer stalls it.
Real-device proven on a phone; see `test/qr-camera.mjs` and `scripts/phone-serve.mjs`.

### WebRTC · LAN: `webrtc-transport.mjs` + `sdp-qr.mjs`
A direct datachannel on a shared LAN with **no signaling server**. `createOfferer` /
`createAnswerer` build an `RTCPeerConnection` with `iceServers:[]` and wait for ICE to
complete (**non-trickle**, capped at 3.5 s so offline/VPN interfaces never stall), so a
single ~1–4 KB base64 SDP blob each way is enough. The page moves it either by copy/paste
or via **SDP-over-QR (`sdp-qr.mjs`)**: the SDP blob is gzipped and rendered as a single
QR code (`KF2SDP:<b64>` when <= 1,400 base64 chars, automatically falling back to cycling
fountain droplets `KF2F:...` on oversized multi-NIC SDPs). The grain rides as gzipped
binary chunked under 16 KB over the reliable, ordered datachannel (so no sequencing
needed); on open **both grains cross at once**, full-duplex. See `test/webrtc-lan.mjs`
(two real Chromium pages; launched with `--disable-features=WebRtcHideLocalIpsWithMdns`
so loopback connects without STUN) and `test/site-browser.mjs`.

### Acoustic · air-gap: `audio-transport.mjs`
The universal fallback: speaker to microphone, no camera and no network. Rides
**GGwave** (vendored `ggwave.js`, MFSK + Reed-Solomon over Web Audio). Because the
acoustic link is byte-clean and GGwave guards each burst, this skin is thinner than the
QR one, with **no base64 and no frame tag**: each packet is one raw fountain droplet, and
the droplet's own 20-byte header identifies a KEYflower droplet and rejects a foreign
or mismatched stream.

- **blockSize 120 ⇒ droplet = 140 bytes = GGwave's largest reliable payload.** (Measured:
  140 B round-trips, 160 B truncates to 140 and fails. `MAX_PACKET` guards it.)
- Transmit: fountain droplet → `ggwave.encode(...)` → an **Int8Array holding the raw
  bytes of a Float32 waveform**: view it as `Float32Array` and play it with a
  `BufferSource`, looping forever.
- Listen: `getUserMedia` with **echoCancellation / noiseSuppression / autoGainControl
  all off** (they are tuned for speech and strip the high-frequency data tones), samples
  through a `ScriptProcessorNode` into `ggwave.decode`, which returns a **signed
  Int8Array** of payload bytes; reinterpret as `Uint8Array` before handing it to the
  reassembler, or bytes > 127 read negative.
- Push the AudioContext's `sampleRate` into GGwave's
  `parameters.sampleRate{,Inp,Out}` so encode and the mic agree.
- AUDIBLE_FAST carries ~15 B/s (~9.3 s per 140-byte burst), so a full grain is several
  minutes. That is inherent to data-over-sound; it is the last resort, not the default.

## Why no Bluetooth

Web Bluetooth only lets a browser be a **central** (a GATT client), never a peripheral,
so two browsers can't pair directly: there's nothing for the other side to connect to,
and no peripheral to test against. The acoustic transport fills the same "no camera, no
network" gap without that limitation. The original Web-Bluetooth-GATT plan is kept in
the repo `BACKLOG.md` under "Original BLE plan (SUPERSEDED)" for the record.

## Offline / zero-dep

Every transport library is **vendored** and runs entirely in the page (nothing is
fetched from a CDN at runtime), so all paths work offline / air-gapped. See `VENDOR.md`
for the exact versions, licenses and SHA-256s (`qrcode.mjs`, `jsQR.js`, `ggwave.js`).
The KEYflower-authored glue (`fountain.mjs`, `wire-codec.mjs`, `qr-transport.mjs`,
`qr-fountain.mjs`, `webrtc-transport.mjs`, `sdp-qr.mjs`, `audio-transport.mjs`)
carries no third-party code. The `keyflower` npm package stays **zero runtime
dependency**: these files are browser-only site assets, not npm deps.

## iOS / Chromium reality

Animated QR, WebRTC-LAN, and GGwave acoustic **all work on iOS Safari** (jsQR is pure
JS; WebRTC and Web Audio + `getUserMedia` are supported). Bluetooth was the only
candidate that didn't, which is why it isn't offered. The WebRTC test launches Chromium
with `--disable-features=WebRtcHideLocalIpsWithMdns` only because headless Chromium
otherwise hides LAN host candidates behind mDNS `.local` names; real browsers on a real
LAN don't need that flag.
