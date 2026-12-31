# Start here

KEYflower keeps your files, your identity and your AI agents' conversations
private, including from future quantum computers. It is one password-protected
keyfile on your own machine, a command-line tool (`kf`) and a JavaScript
library, with no cloud account and no certificate authority. It is open source
(MIT) and runs on Node 24 or newer with no outside dependencies.

This page is the one-page overview. Every section links to the page that goes
deeper.

## What it is for

| You want to | KEYflower gives you | Read more |
|---|---|---|
| Encrypt traffic between AI agents | A post-quantum tunnel around any MCP server, pinned peers, deny-by-default tool access, and a relay that sees only ciphertext | [Agent tunnels](agent-tunnels.md), [Tool policy reference](tool-policy.md), [Relay](relay.md) |
| Prove who you are and sign what you ship | Post-quantum identity cards, scoped pins, detached signatures, live proofs, rotation and a fail-closed revocation list | [Identity](identity.md) |
| Encrypt files and lock keys to one computer | A keyfile that encrypts files, can be sealed to the computer's TPM chip, rotates keys in memory, and pairs devices by QR code, local network or sound | [Keys & files](keys-and-files.md), [Hardware binding](hardware-binding.md), [Pairing transports](pairing-transports.md) |
| Give many agents or customers their own keys | Gardens: one plot per tenant, linked in a ring, star or mesh, each one retirable on its own | [Gardens & topologies](gardens.md) |

Previews build on these. **Agentic payments** lets an agent pay inside limits
you set, by two very different paths: the
[on-chain wallet on Avalanche](agent-wallet.md) and
[payment cards on Stripe](card-rail.md), compared on
[Agentic payments: the two paths](payments.md). The **Agent Gateway** lets
agents act on regulated tokenized assets without holding the keys. All of them
run on test money only and are not for real money yet.

## The idea in four sentences

1. A **flower** is your keyfile. Its growth pattern is public; the
   randomness folded in at each step is the secret.
2. It **grows** one way, so a key stolen today cannot unlock yesterday's data,
   while a separate storage keyring keeps your files readable.
3. Two flowers **pollinate**: they swap signed pollen off the internet and
   both derive the same key, so there is no key exchange on the wire for an
   attacker to record.
4. Live conversations run a ratchet that adds a fresh post-quantum secret
   every turn, so a leaked session **heals** itself after one round.

The full walk-through is [The flower metaphor & mechanics](flower-mechanics.md).
The jobs of each key are on [Key roles](key-roles.md), and how the parts fit
together is on [Architecture](architecture.md).

## Why post-quantum

Attackers can record encrypted traffic now and unlock it once a quantum
computer exists. KEYflower uses only the NSA's CNSA 2.0 algorithms
(ML-KEM-1024, ML-DSA-87, AES-256-GCM, SHA-384) and never sends a classical
key exchange. The reasoning is on [Why post-quantum](why-post-quantum.md); the
exact algorithms are on [Cryptography at a glance](cryptography.md).

## Where it stops

Read this before relying on it:

- **Not yet independently audited.** The algorithms are OpenSSL 3.5's; the
  protocol KEYflower builds on top has not had an outside review.
- **Not government-certified.** CNSA 2.0 alignment covers the algorithm
  choice; stock Node 24 has no validated FIPS 140-3 module. See
  [CNSA 2.0 & FIPS status](cnsa-fips.md).
- **Protects data, not a hacked computer.** Keys on disk and traffic in
  transit are covered; a machine whose memory an attacker can read is not.
- **Metadata is visible.** Headers, timing and sizes are authenticated, not
  hidden.

Everything else is on [Security model & limits](security-model.md), and the
evidence a reviewer needs is in the [Audit pack](audit-pack.md).

## Try it

- **In the browser, nothing to install:** step through the mechanics on the
  [mechanics page](../../site/bouquet.html), pair two devices on the
  [pollination demo](../../site/setup/pair.html), or explore a multi-flower
  workspace on the [garden view](../../site/setup/garden.html).
- **On your machine:** `npm i -g keyflower` (Node 24 or newer), then `kf help`.
  Step-by-step setup guides are coming to the setup portal; until then the
  [CLI reference](cli.md) and the
  [README](../../README.md) list every command.
- **For AI agents:** machine-readable summaries are on
  [For AI agents](for-ai-agents.md).
