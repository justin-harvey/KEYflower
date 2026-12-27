# Architecture

KEYflower is four planes around one keyfile. Each plane answers one question:
how do two devices first agree on a key, where do keys live, how is live
traffic protected, and how do you know who is on the other end.

| Plane | Plain question | What it uses | Read more |
|---|---|---|---|
| 01 Bootstrap | How do two devices first share a key? | Off-wire pollination (QR, local network, sound) or online `kf pair` (ML-KEM-1024 handshake), pinned SHA-384 fingerprints, no classical Diffie-Hellman | [Pairing transports](pairing-transports.md), [Relay](relay.md) |
| 02 Keystore | Where do the keys live? | One flower file: ratcheting root (living in RAM when ticking), 365-day storage keyring, `0600` file mode, optional TPM 2.0 binding, PBKDF2-HMAC-SHA384 + AES-256-GCM wrapping | [Keys & files](keys-and-files.md), [Living keys](living-keys.md), [Hardware binding](hardware-binding.md) |
| 03 Channels | How is live traffic protected? | Self-healing ML-KEM-1024 ratchet over Unix sockets, TCP or a blind WebSocket relay; deny-by-default tool access for agents; multi-flower gardens | [Encrypted chat & the ratchet](encrypted-chat.md), [Agent tunnels](agent-tunnels.md), [Gardens & topologies](gardens.md) |
| 04 Identity | Who is on the other end? | ML-DSA-87 cards, scoped `@alias` pins, detached signatures, proofs of possession, fail-closed local revocation list, dual-signed rotation | [Identity](identity.md) |

## How the planes connect

```
              ┌──────────────────────── one flower file (0600) ────────────────────────┐
              │  identity key (ML-DSA-87)   ratcheting root   storage keyring (365 d)  │
              └──────┬───────────────────────────┬───────────────────────┬─────────────┘
                     │ signs                     │ seeds                 │ seals
                     ▼                           ▼                       ▼
   01 Bootstrap: pollen / kf pair ──►  03 Channels: ratchet  ──►   02 Keystore: .kf files
                     │                           │
                     └──── 04 Identity: pins, signatures, revocation ────┘
```

1. **Bootstrap** gives two flowers a shared root, either from pollen handed
   over off the wire or from an authenticated online handshake. The identity
   key signs every grain and prekey; the peer checks the fingerprint.
2. **Channels** start a session ratchet from that root. Every turn adds a
   fresh ML-KEM-1024 secret, so the channel heals after a leak.
3. **Keystore** keeps durable files under the storage keyring, apart from the
   moving root, and two pollinated flowers share that keyring.
4. **Identity** runs through all of them: the pins and the revocation list are
   checked before any pollination, tunnel, signature check or proof is
   accepted, and a revoked key fails closed everywhere.

The roles of each key are on [Key roles](key-roles.md).

## Signature domains

Every ML-DSA-87 signature signs `"<domain>\n" + payload`. Each domain is a
unique label, so a signature made for one job can never verify as another,
even when two payloads happen to look alike.

KEYflower ships **23** domains, 16 in the core and 7 in preview modules:

| Area | Domains |
|---|---|
| Keystore and release | `keyflower/v2/pollen`, `keyflower/v2/migrant`, `keyflower/v2/release` |
| Ratchet | `keyflower/ratchet/v2/prekey`, `keyflower/ratchet/v2/rekey`, `keyflower/ratchet/v2/first-message` |
| Identity | `id-card`, `id-sign`, `id-proof`, `id-revoke`, `id-rotate-old`, `id-rotate-new` (all under `keyflower/v2/`) |
| Online handshake and relay | `online-hello`, `online-accept`, `online-confirm`, `relay-claim` (all under `keyflower/v2/`) |
| Preview modules | `erc3643-intent`, `erc3643-approval`, `erc3643-l1-intent`, `erc3643-l1-approval`, `agent-spend`, `agent-spend-approval`, `stego-pack` (all under `keyflower/v2/`) |

The registry with
payloads and signers is in the
[identity spec](../../ID-DESIGN.md#3-complete-repository-signature-domain-separation-registry)
and mirrored in [Cryptography at a glance](cryptography.md).

## One file names every algorithm

`src/suite.mjs` is the single place algorithm names appear. Every other module
asks it for "the suite" instead of naming SHA-384 or ML-KEM-1024 itself, and
the test suite fails if any module imports `node:crypto` directly or writes an
algorithm literal. That is how a CNSA-only build is enforced, and how a future
suite can replace this one in one place (`kf migrate`, `kf reseal`). See
[CNSA 2.0 & FIPS status](cnsa-fips.md).

## Where the code lives

| Module | Plane | Job |
|---|---|---|
| `keyflower.mjs` | Keystore | Plant, grow, pollen, pollinate, seal and open |
| `storage.mjs` | Keystore | Storage keyring, per-file keys, cryptoperiod |
| `living.mjs` | Keystore | `LivingFlower`: the root that ticks in memory |
| `src/hwkey.mjs` | Keystore | TPM 2.0 binding |
| `migration.mjs` | Channels | Timed, signed migrants between paired flowers |
| `ratchet.mjs` | Channels | Post-quantum double ratchet |
| `session.mjs` | Channels | Saved chat sessions and invites |
| `tunnel/` | Channels | Framing, padding, relay transport, MCP bridge and tool policy |
| `garden.mjs` | Channels | Multi-flower gardens and topologies |
| `handshake.mjs` | Bootstrap | Online ML-KEM-1024 handshake |
| `identity.mjs` | Identity | Cards, pins, signatures, proofs, rotation, revocation |
| `src/suite.mjs` | All | Algorithm names, KDF, AEAD and signature wrappers |
| `cli.mjs` | All | The `kf` command |
| `agent/` | Modules (preview) | Agent Wallet and Agent Gateway |

The wire formats these modules read and write are on
[Wire format](wire-format.md).

## Where next

- **What each key is for:** [Key roles](key-roles.md).
- **What it does not protect:** [Security model & limits](security-model.md).
- **Try it:** see the planes in action on the
  [garden view](../../site/setup/garden.html) (channels and identity across many
  flowers) or the [pollination demo](../../site/setup/pair.html) (bootstrap).
