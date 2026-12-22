## Install and import

KEYflower is one zero-dependency ESM package for Node 24 or newer (Node 24 ships
OpenSSL 3.5, which has ML-KEM and ML-DSA built in). The same package gives you
the `kf` command line and the library behind it.

```bash
npm install keyflower
```

Each feature lives behind its own import path, so you load only what you use.
The core keystore is `keyflower`; everything else is `keyflower/<name>`.

```js
import { plant, backup, restore, identityFingerprint } from "keyflower";
import { ensureStorage, storageSeal, storageOpen } from "keyflower/storage";

const flower = plant({ label: "demo" });     // fresh ML-DSA-87 identity + root
ensureStorage(flower);                       // stable storage keyring for files

const sealed = storageSeal(flower, Buffer.from("hello"));
console.log(storageOpen(flower, sealed).toString()); // "hello"

const blob = backup(flower, "a long passphrase");   // what a .flower file holds
const again = restore(blob, "a long passphrase");
console.log(identityFingerprint(again) === identityFingerprint(flower)); // true
```

`test:wiki` runs this example against the code on every build. The CLI is a thin
layer over these same functions, so the [CLI reference](cli.md) is also a map of
what each module can do.

## Ground rules

- **Algorithms come from one file.** Modules ask `keyflower/suite` for their
  primitives instead of naming algorithms or importing `node:crypto` themselves,
  and section 0 of `npm test` fails if one does. That one file is how the CNSA
  2.0 default and the CNSA-only mode (`KEYFLOWER_REQUIRE_CNSA2=1`) are enforced;
  see [CNSA 2.0 & FIPS](cnsa-fips.md).
- **The keystore core is pure.** `keyflower`, `keyflower/storage`,
  `keyflower/ratchet` and `keyflower/living` take and return objects and
  buffers; they never open sockets, and the only outside thing they touch is
  the TPM, when a flower is hardware-bound. Saving a flower to disk is your
  call (the CLI writes `backup()` output to a `0600` file).
- **I/O only where it is the job.** The trust store and CRL in
  `keyflower/identity`, file-drop migration, gardens and TPM binding use the
  file system. Sockets live in `keyflower/tunnel/net`, `keyflower/tunnel/relay`
  and `keyflower/tunnel/relay-server`. The Agent Wallet and ERC-3643 readers
  call a JSON-RPC URL you pass in.
- **Errors throw.** A wrong passphrase, a tampered ciphertext or a bad
  signature throws instead of returning something partial.
- **Unaudited protocols.** The primitives are OpenSSL's; the ratchet, the
  online handshake and the tunnel framing built on them have not had an
  independent audit yet. See [Security model](security-model.md).
