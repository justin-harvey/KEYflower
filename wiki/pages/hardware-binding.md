# Hardware binding

A flower file is protected by your passphrase. That stops someone who copies
the file but does not know the passphrase. Hardware binding adds a second lock
that a copied file can never carry with it: a key held by the **TPM 2.0**
security chip in one computer. A stolen file plus the right passphrase still
will not open anywhere else.

## How it works

1. KEYflower makes a random 256-bit **key-encryption key** (KEK) and has the
   TPM seal it, so only this chip can unseal it again.
2. The flower's secret parts (the storage keyring, the identity private key
   and the root key) are encrypted under that KEK with AES-256-GCM.
3. That inner blob goes inside the usual passphrase-wrapped flower file. The
   outer envelope does not change.
4. The inner blob is bound, as authenticated data, to the flower's label,
   seed, generation, public identity key and TPM handle, so it cannot be moved
   onto a different flower.

To unlock, KEYflower needs both the passphrase (outer layer) and the same TPM
(inner layer).

## What the TPM side does

KEYflower talks to the chip through the standard `tpm2-tools` programs
(`tpm2_getcap`, `tpm2_createprimary`, `tpm2_create`, `tpm2_load`,
`tpm2_unseal`), over `/dev/tpmrm0` by default (or `KEYFLOWER_TPM_TCTI`).
No npm dependency is added.

- **No chip storage used.** The parent key is recreated from the chip's own
  internal seed each time, so no persistent TPM slot is taken. The sealed
  object travels inside the flower file.
- **Cannot be copied to another chip.** The sealed object is created
  `fixedtpm|fixedparent`, so the TPM refuses to export it.
- **Not tied to boot measurements.** Binding is to the chip, not to PCR
  values, so BIOS and kernel updates do not lock you out.
- **Secrets stay off the command line.** The KEK passes to and from
  `tpm2-tools` only on stdin and stdout, never as an argument (visible in
  `ps`) and never in a temporary file.
- **CNSA-friendly parent.** The preferred parent key profile is ECC P-384 with
  AES-256 and SHA-384. SHA-256 profiles exist as fallbacks for older chips and
  are refused in CNSA-only mode.

## Recovery: write the backup first

A bound flower is useless without its chip. If the machine dies, or the TPM
is cleared, the flower is gone. So both binding commands take
`--recovery FILE`, which writes a **passphrase-only** copy (not device-bound)
before binding. Store it offline, and protect it like the unbound flower it
is.

Without `--recovery`, KEYflower warns you that losing the device loses the
flower.

## Commands

```bash
# a new flower sealed to this machine, with an offline recovery file
kf plant --label marigold --bind --recovery marigold.recovery
# or bind a flower you already have
kf bind --provider tpm2 --recovery marigold.recovery
# remove the binding (needs the bound machine)
kf unbind
```

`kf info` shows whether a flower is bound and to which chip profile. Garden
plots can be bound too: `kf garden plant NAME --bind --recovery FILE`.
Binding needs a CNSA 2.0 (suite v2) flower; run `kf migrate` first on an old
one.

There is also a `--provider mock` for tests. It keeps the KEK in a local file,
is **not** hardware-bound, and says so in `kf info`. Do not use it for real
keys.

## Requirements and status

- Linux with a TPM 2.0 chip, `tpm2-tools` installed, and read/write access to
  the device (for example, your user in the `tss` group).
- `KEYFLOWER_HW=tpm2 npm run test:hw` drives the real CLI end to end against
  the chip on your machine. Without that variable it skips, so CI never needs
  hardware.
- Binding protects the keys at rest. Once a flower is unlocked, its keys are
  in memory like any other program's; see [Living keys](living-keys.md) and
  [Security model & limits](security-model.md).

## Where next

- **The file being protected:** [Keys & files](keys-and-files.md).
- **Keys that never touch disk at all:** [Living keys](living-keys.md).
- **Try it:** the [mechanics page](../../site/bouquet.html) shows the four
  key roles the binding wraps.
