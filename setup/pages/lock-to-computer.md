# Lock it to this computer

## Before you start

- Linux with a **TPM 2.0** chip and the `tpm2-tools` programs installed.
- Read and write access to the chip, usually by being in the `tss` group.
- A CNSA 2.0 (suite v2) flower. Every new flower is; run `kf migrate` on an
  old one first.

On Debian or Ubuntu, for example:

```bash
sudo apt install tpm2-tools
sudo usermod -aG tss "$USER"           # then log out and back in
```

## 1. Bind a new flower, or one you already have

Always write the recovery file. A bound flower is useless without its chip,
so if the machine dies or the TPM is cleared, the recovery file is the only
way back.

```bash
# a new flower sealed to this machine, with an offline recovery file
kf plant --label marigold --bind --recovery marigold.recovery

# or bind a flower you already have
kf bind --provider tpm2 --recovery marigold.recovery
```

Store `marigold.recovery` offline. It is protected by your passphrase only,
so guard it like an unbound flower.

## 2. Check the binding

```bash
kf info                                # "bound to:" names the chip profile
```

## 3. Remove the binding (optional)

```bash
kf unbind                              # needs the bound machine
```

## Check it worked

`kf info` no longer says `bound to: none`. Copy the flower to another machine
and it will not open there, even with the right passphrase. To drive the real
chip end to end, run `KEYFLOWER_HW=tpm2 npm run test:hw` from a clone (see
[Check your install](setup:check-install)).

## Learn how it works

- [Hardware binding](wiki:hardware-binding): what the TPM seals and why it
  cannot be copied to another chip.
- [Security model & limits](wiki:security-model): what binding does not
  protect (keys in memory while unlocked).
