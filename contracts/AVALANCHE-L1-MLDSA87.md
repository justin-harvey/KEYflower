# Avalanche L1 On-Chain ML-DSA-87 Verification Precompile

**Turning KEYflower's post-quantum audit commitment into on-chain post-quantum enforcement on a permissioned Avalanche L1 (Subnet-EVM).**

On standard EVMs (Ethereum, Avalanche Fuji / C-Chain), `KeyflowerAgentGateway` authenticates operators and guardians via classical ECDSA / ERC-1271 and records ML-DSA-87 documents as audit commitments (`pqAttestation` / `pqApprovalAttestation`). On a **permissioned Avalanche L1**, Subnet-EVM supports custom Go precompiles in the `0x0300...0000`–`0x03ff...ffff` address space. This package adds a native **FIPS 204 ML-DSA-87 + SHA-384 SPKI** precompile at `0x0300000000000000000000000000000000000087` and wires `KeyflowerAgentGateway.sol` to verify operator intents and guardian approvals directly on-chain.

---

## 1. Precompile Specification (`IMlDsa87Verifier`)

- **Canonical L1 Address:** `0x0300000000000000000000000000000000000087`
- **Subnet-EVM Genesis Key:** `"mlDsa87VerifierConfig": { "blockTimestamp": 0 }`
- **Algorithm:** Pure FIPS 204 **ML-DSA-87** (NIST Category 5, context string `ctx = ""`) + **SHA-384** (FIPS 180-4)
- **Exact Byte Sizes:**
  - Raw ML-DSA-87 public key: `2,592` bytes
  - Canonical ASN.1 SPKI DER public key: `2,614` bytes (`22`-byte OID `2.16.840.1.101.3.4.3.19` header `30820a32300b060960864801650304031303820a2100` + `2,592`-byte raw key)
  - ML-DSA-87 signature: `4,627` bytes
  - Maximum message size: `65,536` bytes (`64 KiB` DoS bound)

### ABI Methods & Gas Schedule

| Function | Selector | Return Size | Gas Cost | Behavior |
|---|---|---|---|---|
| `verify(bytes publicKey, bytes message, bytes signature) view returns (bool)` | `0xde8f50a1` | `32` B | `25,000 + 50 * ceil(len(msg)/32)` | Accepts raw `2,592` B or canonical `2,614` B SPKI DER key; returns `false` on bad key/header/sig |
| `verifyKeyflower(bytes spkiPublicKey, bytes message, bytes signature) view returns (bool, bytes16, bytes32)` | `0x57a2a098` | `96` B | `25,000 + 50 * ceil(len(msg)/32)` | Requires canonical `2,614` B SPKI DER key; verifies FIPS 204 ML-DSA-87; returns `(true, sha384[0..16], sha384[16..48])` or `(false, 0, 0)` |
| `keyflowerDigest(bytes spkiPublicKey) view returns (bool, bytes16, bytes32)` | `0x4b71b037` | `96` B | `3,000` | Validates SPKI DER header and returns `(true, sha384[0..16], sha384[16..48])` |

---

## 2. Cryptographic Binding & Quantum Security Model

### Why 48-Byte Full SHA-384 Key Binding (`pqFingerprint || pqKeyHashTail`)?

KEYflower's human-comparable fingerprint (`bytes16 pqFingerprint`) is the first 16 bytes (`128` bits) of `SHA-384(spkiDer)`. While 128 bits is ample classically, **Grover's algorithm** reduces quantum second-preimage resistance of a 128-bit digest to 2^64, which is below CNSA 2.0's post-quantum bar.

To achieve full **CNSA 2.0 Category 5** (2^192 quantum second-preimage resistance) with only **one extra storage slot** per operator or guardian and zero 2.6 KB on-chain key bloat:

1. `KeyflowerAgentGateway` stores `bytes32 operatorPqKeyTail[op]` and `bytes32 guardianPqKeyTail[g]`, holding `SHA-384(spkiDer)[16..48]`.
2. Together, `(pqFingerprint, pqKeyHashTail)` commits to the **full 384-bit SHA-384 digest** of the operator's or guardian's SPKI DER public key.
3. On every on-chain verification, `_verifyOnChainMlDsa` invokes `IMlDsa87Verifier.verifyKeyflower` via bounded `STATICCALL` and requires BOTH `fp == expectedFp` AND `tail == expectedTail`.
4. Rotating an operator's or guardian's `pqFingerprint` automatically clears the stored `pqKeyHashTail` so a stale key commitment can never linger. If `pqKeyHashTail == 0`, on-chain PQ calls fail closed (`PqKeyNotRegistered`).

### Why Fixed Binary Domain-Separated Messages (No On-Chain JSON Parsing)?

Solidity constructs exact, fixed-length, injective messages directly from the on-chain structs:

- **Operator intent (`intentPqMessage`, 99 bytes, 17th ML-DSA-87 domain):**
  ```
  "keyflower/v2/erc3643-l1-intent\n" (31 B) || intentId (32 B) || operator (20 B) || pqFingerprint (16 B)
  ```
- **Guardian approval / veto (`approvalPqMessage`, 101 bytes, 18th ML-DSA-87 domain):**
  ```
  "keyflower/v2/erc3643-l1-approval\n" (33 B) || approvalDigest (32 B) || guardian (20 B) || pqFingerprint (16 B)
  ```

Because `intentId = intentDigest(it)` covers `(chainId, gateway, token, action, from, to, amount, onchainId, pqAttestation, nonce, deadline)` and `pqAttestation = keccak256(canonical(signedDoc))` commits to the full off-chain ML-DSA-87 intent document (`reason`, `evidence`, `issuedAt`), a quantum adversary who breaks secp256k1 ECDSA **cannot** substitute fields, replay across chains/gateways/operators, or forge intents or approvals.

### Bounded `STATICCALL` Defenses in `KeyflowerAgentGateway._verifyOnChainMlDsa`

- `setMlDsaVerifier` rejects standard EVM precompile addresses (`<= 0xff`, blocking accidental misconfiguration such as `0x04` identity) and refuses clearing to `address(0)` while on-chain PQ enforcement is active.
- `STATICCALL` prevents state mutation; copies at most `96` bytes (immune to return-bombs); enforces `returndatasize() == 0x60` (immune to empty returns from EOAs or unactivated precompiles and oversized returns); validates canonical `bool == 1` and zeroed trailing bits on `bytes16`.

---

## 3. On-Chain Modes & Kill Switches

| Path | Function | Auth Enforced On-Chain | Relayer Mode |
|---|---|---|---|
| Classical operator | `submit(it, ecdsaSig)` | ECDSA only (blocked when `requireOnChainPqIntents = true`) | `mode: "ecdsa"` |
| Pure PQ operator | `submitPq(it, operator, pqPubKey, pqSig)` | On-chain ML-DSA-87 only (no ECDSA key needed) | `mode: "pq"` |
| Dual-auth operator | `submitWithPq(it, ecdsaSig, pqPubKey, pqSig)` | BOTH ECDSA + on-chain ML-DSA-87 | `mode: "dual"` |
| Pure PQ guardian | `approveByPqSig(ap, pqPubKey, pqSig)` | On-chain ML-DSA-87 only (no ECDSA/Safe key needed) | `mode: "pq"` |
| Dual-auth guardian (EOA / Safe) | `approveBySigWithPq(ap, sig, pqPubKey, pqSig)` | BOTH EOA ECDSA or Safe ERC-1271 + on-chain ML-DSA-87 | `mode: "dual"` / `"erc1271-pq"` |

- **Retroactive safety:** If governance enables `setOnChainPqPolicy(true, true)`, pre-existing classical proposals submitted before activation cannot execute (`OnChainPqRequired`).
- **Unconditional emergency stop:** Classical `veto()`, `vetoWithPq()`, and `approveBySig(..., VETO)` remain unconditionally available even when `requireOnChainPqApprovals = true`.

---

## 4. Building & Running the Permissioned Avalanche L1 (Go / Subnet-EVM)

The Go precompile package lives in `contracts/avalanche-l1/`:

```
contracts/avalanche-l1/
├── go.mod
├── genesis.json                          # chainId 431130 + mlDsa87VerifierConfig + allowlists
└── precompile/mldsa87/
    ├── config.go                         # Subnet-EVM upgrade config (blockTimestamp)
    ├── module.go                         # Module registration at 0x0300...0087
    ├── contract.go                       # FIPS 204 ML-DSA-87 (cloudflare/circl) + SHA-384 SPKI
    ├── contract_test.go                  # Go unit tests + cross-language OpenSSL 3.5 KAT test
    └── testdata/keyflower_kat.json       # Real KEYflower Node 24 / OpenSSL 3.5 KAT vector
```

### Integrating into `precompile-evm` / `subnet-evm`

1. Import the precompile package in your Avalanche L1 `plugin/main.go` (or `precompile-evm/plugin/main.go`):
   ```go
   import _ "github.com/justin-harvey/keyflower-avalanche-l1/precompile/mldsa87"
   ```
2. Run the Go unit & cross-language KAT suite on a Go 1.23+ host:
   ```bash
   cd contracts/avalanche-l1
   go mod tidy
   go test -v ./precompile/mldsa87/...
   ```
3. Launch your local or institutional permissioned Avalanche L1 with `contracts/avalanche-l1/genesis.json` (e.g. via `avalanche blockchain create` / `avalanche blockchain deploy` with your custom Subnet-EVM binary).
4. Configure the gateway on your L1:
   ```bash
   # Print bytes16 fingerprint + bytes32 SHA-384 key tail
   kf erc3643 info -f op.flower
   kf erc3643 info -f guardian1.flower

   # Governance calls on the L1 gateway
   #   setMlDsaVerifier(0x0300000000000000000000000000000000000087)
   #   setOperator(opAddr, opFpBytes16, scopes, ...)
   #   setOperatorPqKeyTail(opAddr, opKeyHashTail)
   #   setGuardianPqIdentity(g1Addr, g1FpBytes16)
   #   setGuardianPqKeyTail(g1Addr, g1KeyHashTail)
   #   setOnChainPqPolicy(true, true)

   # Prepare and approve with --l1 to attach on-chain ML-DSA-87 auth bundles
   kf erc3643 prepare FREEZE_PARTIAL --chain-id 431130 --gateway 0x... --operator 0x... \
     --token 0x... --from 0x... --amount 50000 --reason "Margin call" --l1 -f op.flower
   kf erc3643 approve bundle.json --guardian 0x... --reason "Cure elapsed" --l1 -f guardian1.flower
   ```

---

## 5. Local Automated Verification (Real OpenSSL 3.5 FIPS 204 Precompile)

Even without a live Go Subnet-EVM node, `contracts/scripts/l1-precompile-sim.mjs` registers the exact `IMlDsa87Verifier` precompile at `0x0300000000000000000000000000000000000087` inside an in-process Ganache EVM backed by real Node 24 OpenSSL 3.5 FIPS 204 ML-DSA-87 + SHA-384 verification and exact Subnet-EVM gas metering:

```bash
npm run test:erc3643-l1
# or: cd contracts && npm run test:l1
```

*Honest note:* the Go package is built against the real `subnet-evm` v0.7.0 and its tests run in CI (`.github/workflows/contracts.yml`), including a signature made by KEYflower. It has not run inside a live Avalanche L1 node, and the gateway contract and precompile are unaudited. Run `go test` against your target `subnet-evm` version and get an independent audit before production use. With a compiler that defaults to C23, set `CGO_CFLAGS="-O2 -g -std=gnu17"`.
