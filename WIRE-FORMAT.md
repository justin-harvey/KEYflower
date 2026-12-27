# KEYflower Unified Container & Protocol Wire Specification

_Consolidated specification for external cryptographic review (Gate 1 in
`tunnel/PRODUCTION-GATES.md`) and interoperability testing. All algorithms are
sourced solely from `src/suite.mjs`._

---

## 1. General Parsing & Encoding Invariants

1. **Canonical JSON (`src/suite.mjs` `canonical()`):** All hashed or signed JSON
   objects use deterministic key-sorted JSON with no extraneous whitespace.
   `canonical()` is **injective**: it throws `TypeError` on `undefined`,
   non-finite numbers (`NaN`, `Infinity`, `-Infinity`), `bigint`, symbols,
   functions, and non-plain objects (`Buffer`, typed arrays, `Date`, class
   instances).
2. **Pre-`JSON.parse` size bounds:** Every network or untrusted-artifact parser
   checks byte length **before** calling `JSON.parse`:
   - Wire frames & reliable envelopes: `DEFAULT_MAX_FRAME_BYTES = 1 MiB`
   - Public identity cards (`*.id.json`) & rotation certs (`*.rotate.json`): `64 KiB`
   - Detached signatures (`*.kfsig`), proofs (`*.proof.json`), revocation certs (`*.revoke.json`): `32 KiB`
   - Challenges (`*.challenge.json`): `16 KiB`
   - Trust store (`trusted.json`) & local CRL (`revoked.json`): `2 MiB`
3. **Prototype-pollution rejection:** Untrusted identity/trust/CRL JSON inputs
   reject own properties named `__proto__`, `constructor`, or `prototype`.
4. **Public/Private key wire encoding:** SPKI DER base64 for public keys;
   PKCS#8 DER base64 for private keys. Every verification checks
   `keyAlgorithm(pub)` against the suite's exact expected algorithm (`ml-kem-1024`,
   `ml-dsa-87`, or `x25519` in hybrid mode).
5. **Fingerprints:** First 16 bytes of `SHA-384(SPKI_DER)` formatted as 8
   space-separated 4-hex lowercase groups (`xxxx xxxx ... xxxx`), always
   recomputed from the SPKI wire key on verification.
6. **Nonces:** `seal()` and `open()` strictly require a 12-byte `Buffer` or
   `Uint8Array` (`assertNonce`).
7. **Work-factor caps:** Passphrase-wrapped envelopes validate `kdf.kind` and
   `kdf.hash` against the suite before running PBKDF2, and enforce
   `100,000 <= iterations <= MAX_ITERATIONS` (`20,000,000` for `kf2:` flower
   backups; `10,000,000` for `kf2sess:` / `kf2pre:` / `kf2edge:` / `kf2ckpt:`).

---

## 2. Binary & Base64-Prefixed At-Rest Containers

### 2.1 Sealed File Container (`*.kf`, `cli.mjs`)

Binary layout:

```
+--------+------------+--------------+---------------+-------------------+
| "KFLW" | version(1) | u32be(hlen)  | header(UTF-8) | body              |
+--------+------------+--------------+---------------+-------------------+
|<-------------------- AAD in version 2 ------------>|
```

- **Version 1 (suite v1, legacy):**
  - `header`: `{"label": string, "generation": number}` (diagnostic only, **not** AAD)
  - `body`: `nonce(12) | tag(16) | ciphertext`
  - Key: `HKDF-SHA256(rootKey, nonce, "keyflower/v1/msgkey", 32)`
- **Version 2, L2 storage-key default (`header.keyId` present):**
  - `header`: `{"suite": 2, "keyId": "<16-hex>", "label": string, "generation": number}`
  - `body`: `fileSalt(32) | nonce(12) | tag(16) | ciphertext`
  - AAD: entire prefix (`"KFLW" || 0x02 || u32be(hlen) || header`)
  - Key: `HKDF-SHA384(storageKey, fileSalt, "keyflower/v2/storage/file/<keyId>", 32)`
- **Version 2, explicit `--epoch` (no `header.keyId`):**
  - `header`: `{"suite": 2, "label": string, "generation": number}`
  - `body`: `nonce(12) | tag(16) | ciphertext`
  - AAD: entire prefix
  - Key: `HKDF-SHA384(rootKey, nonce, "keyflower/v2/msgkey", 32)`

### 2.2 Pressed Flower Backup (`*.flower`, `keyflower.mjs`)

- **Suite v1 (legacy, no prefix):**
  ```
  base64( salt(16) | nonce(12) | tag(16) | ciphertext )
  ```
  Key: `scrypt(passphrase, salt, N=32768, r=8, p=1, dkLen=32)`. No AAD.
- **Suite v2 (`kf2:` prefix):**
  ```
  "kf2:" + base64( u16be(hlen) | header(UTF-8) | salt(32) | nonce(12) | tag(16) | ciphertext )
  ```
  - `header`: `{"suite": 2, "kdf": {"kind": "pbkdf2", "hash": "sha384", "iterations": 600000}}`
  - AAD: `u16be(hlen) || header`
  - Key: `PBKDF2-HMAC-SHA384(passphrase, salt, iterations, 32)`
  - Decrypted JSON payload: `{ v: 2, label, seed, generation, genome, rootKey, identity, storage }` (or with `hw` inner binding below).
- **L4 Hardware-Bound Inner Wrapper (`p.hw` inside decrypted `kf2:` payload):**
  - Sensitive fields (`rootKey`, `identity.priv`, `storage`) are removed from the
    outer JSON (leaving `identity: { pub }`) and encrypted under a 256-bit KEK
    sealed to the hardware provider (`src/hwkey.mjs`):
    ```json
    "hw": {
      "provider": "tpm2",
      "handle": { "...provider-specific handle..." },
      "blob": { "v": 1, "suite": 2, "nonce": "<b64-12B>", "tag": "<b64-16B>", "ct": "<b64>" }
    }
    ```
  - Inner AEAD AAD:
    `UTF-8("keyflower/v2/hw\n" + canonical({ v, label, seed, generation, pub, provider, handle }))`.

### 2.3 Session, Prekey & Garden Link Envelopes (`session.mjs`)

Shared authenticated base64 envelope format for three distinct prefixes:
- `kf2sess:`: persisted double-ratchet session (`*.session`, mode `0600`); since 0.4.0 it
  also holds `peer` (whose session it is, and whether that was checked)
  and `repair` (the secret for a rekey)
- `kf2pre:`: persisted responder ML-KEM prekey pair (`*.prekey`, mode `0600`)
- `kf2edge:`: persisted garden edge link (`edges/*.link`, mode `0600`; `mode: "local" | "endpoint" | "external"`)

Layout:
```
<PREFIX> + base64( u16be(hlen) | header(UTF-8) | salt(32) | nonce(12) | tag(16) | ciphertext )
```
- `header`: `{"v": <suiteId>, "kdf": <suite.stretch>}`
- AAD: `u16be(hlen) || header`
- Inner decrypted JSON must include `"suite": header.v`.

### 2.4 Fast Tunnel Checkpoint Envelope (`*.session.ckpt`, `src/tunnel-session.mjs`)

Avoids per-message PBKDF2 while keeping crash-safe atomic checkpoints encrypted
on disk (`0600`). A per-session random 32-byte `wrapKey` is passphrase-wrapped
once in the authenticated header, and each checkpoint save runs a single
AES-256-GCM seal under `wrapKey`:

```
"kf2ckpt:" + base64( u16be(hlen) | header(UTF-8) | nonce(12) | tag(16) | ciphertext )
```
- `header`:
  ```json
  {
    "v": 2,
    "kdf": { "kind": "pbkdf2", "hash": "sha384", "iterations": 600000 },
    "wkHdr": "<b64(JSON {v, kdf})>",
    "wkSalt": "<b64-32B>",
    "wkNonce": "<b64-12B>",
    "wkTag": "<b64-16B>",
    "wkCt": "<b64-32B-wrapped-wrapKey>"
  }
  ```
- Inner `wrapKey` AAD: `u16be(wkHdr.length) || wkHdr`.
- Outer checkpoint AAD: `u16be(hlen) || header`.
- Decrypted payload: serialized ratchet session plus optional `_meta` (reliable
  layer's unacked **ciphertext-only** replay queue; zero plaintext on disk).

---

## 3. Pollination, Ratchet & Tunnel Wire Formats

### 3.1 Pollen Grain (`*.pollen.json`, `keyflower.mjs`)

- **Suite v1:** raw serialized genome JSON (unsigned, legacy).
- **Suite v2:**
  ```json
  {
    "v": 2,
    "genome": { "...serialized genome..." },
    "identity": "<ML-DSA-87 SPKI DER b64>",
    "prekey": { "...optional signed prekeyBundle..." },
    "sig": "<ML-DSA-87 sig over 'keyflower/v2/pollen\\n' + canonical(body)>"
  }
  ```

### 3.2 Signed Prekey Bundle (`*.invite.json`, `ratchet.mjs`)

```json
{
  "v": 2,
  "prekey": "<ML-KEM-1024 SPKI DER b64>",
  "identity": "<ML-DSA-87 SPKI DER b64>",
  "hybrid": true,
  "dhPrekey": "<X25519 SPKI DER b64>",
  "sig": "<ML-DSA-87 sig over 'keyflower/ratchet/v2/prekey\\n' + canonical(body)>"
}
```
(`hybrid` and `dhPrekey` are omitted on pure ML-KEM sessions.)

### 3.3 Double-Ratchet Wire Frame (`ratchet.mjs`)

```json
{
  "header": {
    "v": 2,
    "pub": "<sender ML-KEM-1024 SPKI DER b64>",
    "ct": "<ML-KEM-1024 ciphertext b64>",
    "pn": 0,
    "n": 0,
    "dh": "<optional X25519 SPKI DER b64 when hybrid=true>"
  },
  "ciphertext": "<AES-256-GCM ciphertext b64>",
  "tag": "<16-byte GCM tag b64>"
}
```
- `header` is authenticated as GCM AAD via `UTF-8(canonical(header))`.
- Suite v1 omits `header.v`.
- `MAX_SKIP = 1024` skipped message keys total; `MAX_SKIP_CHAINS = 4` receiving
  chain generations retained (evicted keys are zeroed).

**`auth` (suite v2+, since 0.4.0).** Beside `header`, `ciphertext` and `tag`, the
initiator's first messages carry

```json
{ "auth": { "identity": "<ML-DSA-87 SPKI DER b64>", "sig": "<ML-DSA-87 sig b64>" } }
```

`sig` is over `"keyflower/ratchet/v2/first-message\n" + canonical({ v, to, prekey, pub, ct, [dh] })`:
`to` and `prekey` are the responder's identity and signed prekey, the rest comes from
the header. It is sent while `n < 16` and until the initiator has received a message.
A responder that expects a peer checks it before decrypting. It is not part of the
AEAD's associated data; older versions ignore it.

### 3.4 Optional Fixed-Bucket Inner Padding (`tunnel/padding.mjs`)

Applied to plaintext **inside** `ratchetEncrypt` when `--pad-bucket <64..65536>`
is enabled:

```
kf2pad:1:<8-lowercase-hex-utf8-byte-len>:<plaintext><"0"...>
```
- Header is exactly 18 ASCII bytes (`"kf2pad:1:"` + 8 hex digits + `":"`).
- Trailing ASCII `'0'` (`0x30`) bytes pad total UTF-8 byte length to an exact
  multiple of `bucketSize`. Unpadding verifies bucket alignment, header syntax,
  length bounds, and all trailing pad bytes (`0x30`).

### 3.5 Reliable Framing & Authenticated Rekey (`tunnel/reliable-frame.mjs`)

Single-line JSON envelopes (`v: 1`, `epoch >= 0`), parsed with `DEFAULT_MAX_FRAME_BYTES`
checked before `JSON.parse`:

- **Data message (`type: "msg"`):**
  ```json
  { "v": 1, "type": "msg", "epoch": 0, "seq": 1, "ack": 0, "frame": { "...ratchet wire frame..." } }
  ```
- **Acknowledgement (`type: "ack"`):**
  ```json
  { "v": 1, "type": "ack", "epoch": 0, "ack": 1 }
  ```
- **Authenticated 3-way Rekey (`type: "rekey"`, `epoch >= 1`, `MAX_EPOCH_JUMP = 1024`):**
  Every phase carries `identity` + `sig` (`ML-DSA-87` over
  `"keyflower/ratchet/v2/rekey\n" + canonical(body)`), pinned to
  `expectPeerFingerprint` and enforcing no hybrid downgrade:
  - `phase: "request"`: `{ v: 1, type: "rekey", phase: "request", epoch, challenge, hybrid, identity, sig }`
  - `phase: "offer"`: `{ v: 1, type: "rekey", phase: "offer", epoch, salt, challenge, hybrid, [root], bundle, identity, sig }`;
    `root: "session"` (since 0.4.0) says that `salt` goes with the session's repair secret.
    Without it, with the flower's own root, as before
  - `phase: "confirm"`: `{ v: 1, type: "rekey", phase: "confirm", epoch, salt, frame }`; `frame` is
    the first message of the new epoch and carries `auth` (§3.3). Before 0.4.0 it did not,
    though this file said the confirm was signed

### 3.6 Network Socket Framing (`tunnel/net-transport.mjs`)

Over Unix domain sockets (`0600`), TCP, or optional outer TLS/mTLS:
- **`line` framing (default):** UTF-8 JSON frame terminated by `\n` (`0x0a`).
  Bytes buffered beyond `maxFrameBytes` before `\n` trigger immediate disconnect
  (`KF_FRAME_TOO_LARGE`).
- **`length` framing:** `u32be(byteLen) || UTF-8 payload`. Frames with
  `byteLen === 0` or `byteLen > maxFrameBytes`, or containing embedded `\n`/`\r`
  (smuggling guard), trigger immediate disconnect (`KF_FRAME_TOO_LARGE` /
  `KF_FRAME_INVALID`).
- **Pre-AEAD DoS mitigation:** Any malformed frame or failed AEAD/envelope check
  disconnects the socket immediately and increments a per-peer sliding-window
  invalid-attempt counter (default 3 failures per 60 s window).

### 3.7 L3 Living-Flower Migration Envelope (`migration.mjs`)

```json
{
  "v": 2,
  "kind": "migrant",
  "msg": { "...ratchet wire frame whose plaintext is {kind:'migrant', n, why}..." },
  "sig": "<ML-DSA-87 sig over 'keyflower/v2/migrant\\n' + canonical(body)>"
}
```

`why` is `step`, `resend` or, since 0.4.0, `restart`: the initiator began a new
session, because it was restarted or had no answer for nine intervals (twice as long
each further time). That needs no new field. A responder tries a migrant that does not
open in its session as the start of a new one, and takes each start only once. An
older responder does not: it has to be restarted too.

### 3.8 Authenticated Online ML-KEM-1024 Handshake (`handshake.mjs`)

Used by online agents (`kf pair`) so secret `0600` pollen grains never cross an untrusted network or relay. Pre-`JSON.parse` ceiling: `HANDSHAKE_MAX_BYTES = 64 KiB`; suite v2+ only; fail-closed identity pinning (`expectPeerFingerprint` / `expectPeerIdentity`) and local CRL (`isRevoked`) enforcement.

- **Phase 1 (`hello`, Initiator -> Responder):**
  Signed with Initiator ML-DSA-87 over `UTF-8("keyflower/v2/online-hello\n" + canonical(body))`:
  `{ v: 2, kind: "keyflower/online-handshake/v1", phase: "hello", room, nonceA, identity, kemPub, hybrid, [dhPub], sig }`
- **Phase 2 (`accept`, Responder -> Initiator):**
  Responder encapsulates `ss1` (`kemCt`) to `hello.kemPub`, mints ephemeral `kemPub` (+ optional `dhPub`) and signed ratchet `prekeyBundle`, and signs over `UTF-8("keyflower/v2/online-accept\n" + canonical(body))`:
  `{ v: 2, kind: "keyflower/online-handshake/v1", phase: "accept", room, nonceA, nonceB, identity, kemCt, kemPub, prekeyBundle, hybrid, [dhPub], helloDigest, sig }`
- **Phase 3 (`confirm`, Initiator -> Responder):**
  Initiator decapsulates `ss1`, encapsulates `ss2` (`kemCt`) to `accept.kemPub` (+ optional X25519 `dhSS`), computes `transcriptHash = SHA-384("keyflower/v2/online-handshake/transcript\n" + canonical(...))`, derives `sharedRoot = HKDF-SHA384(ss1 || ss2 [|| dhSS], transcriptHash, "keyflower/v2/online-handshake/root", 32)` and `confirmTag = SHA-384(HKDF-SHA384(ikm, transcriptHash, "keyflower/v2/online-handshake/confirm", 32) || transcriptHash)`, and signs over `UTF-8("keyflower/v2/online-confirm\n" + canonical(body))`:
  `{ v: 2, kind: "keyflower/online-handshake/v1", phase: "confirm", room, nonceA, nonceB, identity, kemCt, acceptDigest, confirmTag, sig }`
- **Opaque deterministic room ID (`--room auto`):**
  `deriveRelayRoom(fpA, fpB, { topic })` -> `"kf-" + hex(SHA-384("keyflower/v2/relay-room\n" + canonical({ peers: sorted([fpA, fpB]), topic }))[0..15])`.

### 3.9 Zero-Trust WebSocket Rendezvous Relay (`tunnel/relay-server.mjs`, `tunnel/relay-transport.mjs`)

- Standard RFC 6455 WebSocket (`RELAY_PROTOCOL = "keyflower-relay/v1"`, Upgrade `Sec-WebSocket-Accept` computed with pure-JS RFC 3174 SHA-1 in `tunnel/ws-frame.mjs` for zero-dep FIPS compatibility) over `ws://` or `wss://` at `/room/<roomId>` (`roomId` matching `/^[A-Za-z0-9._:-]{1,128}$/`), plus `GET /healthz` and `GET /` returning non-secret JSON stats (`{ ok, protocol, rooms, peers, uptimeSec }`).
- Strictly blind ciphertext forwarder: holds zero keys, writes nothing to disk, enforces 2-peer room cap (HTTP `409 Conflict` on 3rd peer), `401 Unauthorized` when `--auth-token` / `KEYFLOWER_RELAY_TOKEN` Bearer auth fails, `413` / close `1009` above `maxFrameBytes = 1 MiB`, `429 Too Many Requests` above per-IP connection cap (`32`) or max rooms (`1024`), per-connection frame rate limit (`120` frames/s), and a bounded pending queue (`16` frames / `256 KiB`, `30 s` TTL) for startup join races.

---
- **Room claims (since 0.4.0).** A client that can prove its place in a `kf-<32 hex>`
  room sends `X-Keyflower-Claims: 1` with the upgrade. When the room is full the relay
  lets it wait instead of answering `409`, and sends a WebSocket ping
  `kf-claim/1 <64 hex nonce>`. The answer is a text message `kf-claim/1 ` + JSON
  `{ v, relay, room, nonce, topic, peer, identity, sig }`, with `sig` over
  `"keyflower/v2/relay-claim\n" + canonical(body)`, `relay` = the `Host` header and
  `peer` = the other fingerprint (32 hex). The relay checks that the room name follows
  from `identity`, `peer` and `topic`, asks the occupants the same, closes those that
  don't answer within 5 seconds, and never forwards a message with that prefix. A
  remaining peer gets the ping `kf-peer-changed/1` and connects again.

## 4. Peer Identity & Pinning Artifacts (ID1–ID5, `identity.mjs`)

Full JSON schemas and validation rules are locked in `ID-DESIGN.md §4`. Summary:

| Artifact | `kind` | Domain Prefix | Ceiling | File Mode |
|---|---|---|---|---|
| Public identity card (`*.id.json`) | `keyflower/id/v1` | `keyflower/v2/id-card\n` | 64 KiB | `0644` |
| Detached signature (`*.kfsig`) | `keyflower/sig/v1` | `keyflower/v2/id-sign\n` | 32 KiB | `0644` |
| Challenge (`*.challenge.json`) | `keyflower/id-challenge/v1` | *(unsigned, 32 B nonce, TTL 1–300 s)* | 16 KiB | `0644` / transient |
| Proof (`*.proof.json`) | `keyflower/id-proof/v1` | `keyflower/v2/id-proof\n` | 32 KiB | `0644` / transient |
| Revocation cert (`*.revoke.json`) | `keyflower/id-revoke/v1` | `keyflower/v2/id-revoke\n` | 32 KiB | `0600` (`--prepare`) / `0644` |
| Rotation cert (`*.rotate.json`) | `keyflower/id-rotate/v1` | `keyflower/v2/id-rotate-old\n` & `id-rotate-new\n` | 64 KiB | `0644` |
| Trust store (`trusted.json`) | `keyflower/trusted-peers/v1` | *(local pinned SPKI + scopes)* | 2 MiB | `0600` (atomic) |
| Local CRL (`revoked.json`) | `keyflower/revoked-peers/v1` | *(stores self-authenticating `id-revoke` certs, re-verified on load)* | 2 MiB | `0600` (atomic) |

---

## 5. Browser Pollination Transport Frames (`site/lib/`)

Transport skins move opaque gzipped pollen JSON without altering crypto.
End-to-end authenticity relies on the grain's ML-DSA-87 signature and out-of-band
SHA-384 fingerprint confirmation.

### 5.1 Shared LT Fountain Droplet (`site/lib/fountain.mjs`)

20-byte little-endian header followed by `blockSize` XOR-coded symbol bytes:

| Offset | Type | Field | Notes |
|---|---|---|---|
| `0` | `u16le` | `MAGIC` | `0x464b` (`"KF"`) |
| `2` | `u8` | `VERSION` | `1` |
| `3` | `u8` | `flags` | `0` |
| `4` | `u16le` | `K` | Total source block count |
| `6` | `u16le` | `blockSize` | Symbol byte length |
| `8` | `u32le` | `len` | Original gzipped payload byte length |
| `12` | `u32le` | `crc` | IEEE 802.3 CRC-32 of original gzipped payload |
| `16` | `u32le` | `seed` | `mulberry32` PRNG seed deriving `(degree, blockIndices)` |
| `20..` | `u8[blockSize]` | `symbol` | XOR of selected source blocks |

### 5.2 Transport Skin Wrappers

- **Animated QR (Fountain, default, `site/lib/qr-fountain.mjs`):**
  ASCII frame `KF2F:<base64(droplet)>` (`blockSize = 580` -> 600 B droplet -> ~800 base64 chars).
- **Animated QR (Indexed legacy fallback, `site/lib/qr-transport.mjs`):**
  ASCII frame `KF2Q:<seq>:<total>:<base64(chunk)>`.
- **GGwave Acoustic (`site/lib/audio-transport.mjs`):**
  Raw binary fountain droplets (`blockSize = 120` -> 140 B = `MAX_PACKET`, no ASCII prefix or base64).
- **WebRTC LAN (`site/lib/webrtc-transport.mjs`, `site/lib/sdp-qr.mjs`):**
  - Serverless non-trickle SDP blob: `base64(UTF-8(JSON {"t": "offer"|"answer", "s": sdp}))` (3.5 s ICE-gathering cap).
  - Serverless SDP-over-QR (`site/lib/sdp-qr.mjs`): single-frame ASCII `KF2SDP:<base64(gzip(sdpJson))>` when `<= 1,400` base64 chars (`SDP_SINGLE_MAX_B64`), falling back automatically to multi-frame `KF2F:<base64(droplet)>` LT fountain QR when larger.
  - Reliable ordered datachannel sequence: text `"KFG:<totalGzipBytes>"` -> binary chunks (`<= 16 KiB`) -> text `"KFE"`.
