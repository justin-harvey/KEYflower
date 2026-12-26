# Security model & limits

KEYflower protects keys stored on disk and messages sent between people and
agents. It is built from standard, vetted algorithms, but the parts KEYflower
adds on top have not had an outside review yet. This page collects every
honest boundary from across the site in one place, so you can decide what it
is fit for before you rely on it.

Each marketing page keeps a short version of its own limits. The full list
lives here, grouped by what it is about.

## Protocol

- **Unaudited protocol:** the primitives are OpenSSL 3.5's, but the ratchet,
  online handshake, reliable framing and identity formats have not
  had an independent audit yet. The audit is Gate 1 in the
  [production gates](../../tunnel/PRODUCTION-GATES.md).
- **Unaudited formats:** identity cards, signatures, proofs and certificates
  are documented in the [identity spec](../../ID-DESIGN.md) and the
  [wire format](../../WIRE-FORMAT.md), but have not had an independent audit.
- **Healing is not instant:** the chat ratchet recovers after a key leak only
  once both sides have exchanged one more round of fresh keys. An attacker who
  keeps stealing state on every turn, or who controls a hacked endpoint and
  injects forged steps, prevents that recovery. Details are in
  [Encrypted chat & the ratchet](../../RATCHET-DESIGN.md).
- **Skip-window probing:** a sender can force up to 1,024 cheap key
  derivations per forged packet before the packet is rejected. The cap keeps
  this to a few milliseconds of CPU; it is a small denial-of-service surface,
  not a way to read messages.

## Endpoints & memory

- **Endpoints:** KEYflower protects keys at rest and traffic in transit. It
  does not protect a compromised computer, its memory, or the agent running on
  it.
- **RAM:** JavaScript cannot guarantee that every copy of a key is wiped from
  memory. Binding a flower to the computer's security chip is the stronger
  guard.
- **Weak passphrases and malware are out of scope:** saved chat sessions sit
  on disk inside the same passphrase envelope as a flower, so a weak
  passphrase or malware on the machine defeats them.

## Metadata

- **Metadata:** headers, counters, timing and sizes are authenticated, not
  hidden. Ratchet headers and sequence counters travel as tamper-proof but
  readable data, so someone watching can see when keys rotate and how many
  messages were sent.
- **Message length:** on plain chat, ciphertext length follows plaintext
  length. Agent tunnels can pad messages to fixed sizes (`--pad-bucket`) to
  hide it.

## Relays

- **Relays:** a relay holds no keys and sees no plaintext, but it does see
  room IDs, peer IP addresses and timing. Self-host it and set `--auth-token`
  to control who can use it. See [Relay](../../relay/README.md).

## Agents & tools

- **Authorization, not a sandbox:** the tool policy (`--policy`) decides which
  remote calls an agent may make. It does not isolate the tools themselves, so
  run untrusted tool servers inside operating-system or container isolation
  too.

## Identity

- **Local trust only:** there is no global certificate authority, revocation
  responder or key server. You share identity cards and revocations yourself,
  and a peer only sees a revocation once they import it.
- **A listener does not check who connects:** `--expect` on `kf tunnel listen` and
  `kf mcp serve` picks the policy; the proof is holding the keys from pairing.
  Pair with `kf pair`, where both sides check each other's identity.
- **The out-of-band check matters:** pinning is only as good as the
  fingerprint you confirmed in person or by phone when you ran `--expect`.
  Without that check, someone who controls how the first invite is delivered
  can swap in their own signed key bundle.
- **Clocks:** expiry and challenge time limits use the local clock, within a
  configurable skew.

## Files & keys at rest

- **A flower is a file:** anyone with the file and the passphrase has the
  keys, unless it is bound to the computer's TPM security chip.
- **Recovery over forward secrecy:** backups and the storage keyring keep
  files readable after a key rotation, by design. The storage keyring lives
  inside the passphrase-wrapped flower file, so stealing both file and
  passphrase opens stored files. Use `--epoch` for files that should not
  survive rotation.

## Certification

- **Not FIPS-certified:** stock Node 24 has no validated FIPS 140-3 module, so
  CNSA 2.0 alignment covers the algorithm choices only. What formal
  certification still needs is on [CNSA 2.0 & FIPS status](cnsa-fips.md).

## Scope

- **Non-goals:** no single sign-on, VPN, global certificate authority,
  multi-device fan-out or post-quantum crypto inside the browser.
- **Single conversation, single device:** sessions are saved between runs,
  but there is no sync across devices and no group fan-out.

## Website demos

- **The browser pictures are sketches:** the mechanics page runs a small
  SHA-256 + HKDF model so you can watch the steps happen. The real keystore
  uses the CNSA 2.0 suite (SHA-384, ML-KEM-1024, ML-DSA-87) and mixes in fresh
  random entropy on every step, which the page never shows.
- **The pairing page holds no passphrase:** it checks fingerprints and moves
  pollen grains, then you derive the shared root locally with the command
  line tool.
- **No Bluetooth pairing:** browsers can only act as a Bluetooth client, never
  the device being connected to, so two browsers cannot pair over it. Sound
  covers the same "no camera, no network" case instead.

## Modules (preview)

The Agent Wallet and Agent Gateway are previews. Neither should hold real
value yet.

### Agent Wallet

- **M0 to M4 done, M5 pilot run; testnet only.** The spend module, desk and
  relayer are tested end to end on a local chain, and the pilot ran an
  in-limit spend and an over-limit owner approval on the Avalanche Fuji
  testnet. M5 is not closed: nobody has yet reproduced the runbook from the
  doc alone, and there is no public bundler trace. The post-quantum check on
  your approval happens at the desk and the relayer, not on-chain. Nothing is
  on mainnet or audited.
- **Third-party audit required before real funds.** Fuzz and invariant tests
  and a threat model are done; an independent audit still gates any mainnet
  use. The full threat model is on
  [Agent Wallet: status & limits](../../AGENT-WALLET-THREAT-MODEL.md).
- **Legal review for non-personal use.** Self-custody of your own funds is the
  target. Spending other people's money, or trading for them, can trigger
  money-transmission, custody or investment-adviser rules.

### Agent Gateway

- **Unaudited.** The gateway contract has not had a third-party review. Do not
  put real value behind it before one.
- **On-chain authorization: classical on standard EVMs, post-quantum on a
  permissioned Avalanche L1.** Standard EVM chains check a classical signature
  while recording the post-quantum intent on-chain. Only a permissioned
  Avalanche L1 with the custom ML-DSA-87 verifier can check the post-quantum
  signature on-chain. See
  [Agent Gateway: status & limits](../../contracts/AVALANCHE-L1-MLDSA87.md).
- **Tested against real Tokeny T-REX v4.1.6 + ONCHAINID v2.2.1** on a local
  test chain configured like Avalanche Fuji. Live mainnet use still needs an
  independent audit.
- **Post-quantum guardian approvals are opt-in by default.** Governance has to
  bind each guardian's KEYflower fingerprint and switch the requirement on.
