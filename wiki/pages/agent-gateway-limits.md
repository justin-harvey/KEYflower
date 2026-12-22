> **Testnet tooling only, unaudited.** Don't put real value behind the
> gateway before an independent smart-contract and cryptography audit.

## Where it stands

- **All five roadmap items are shipped:** PQ-signed guardian approvals,
  on-chain ML-DSA-87 verification on a permissioned Avalanche L1, tests
  against real Tokeny T-REX contracts plus Fuji tooling, Safe multisig
  guardians (ERC-1271), and the audit indexer. See the roadmap in the
  [design doc](agent-gateway.md).
- **Tested against real Tokeny T-REX v4.1.6 and ONCHAINID v2.2.1,** including
  `SupplyLimitModule`, `CountryAllowModule`, signed KYC claims and wallet
  recovery, on a local EVM configured as Avalanche Fuji (`chainId 43113`).
  All ten gateway actions run against the real upstream contracts.
- **Fuji tooling is ready, but the gateway has not been broadcast.**
  `contracts/scripts/deploy-fuji.mjs` plans, deploys and verifies a
  deployment, and the runbook below walks it. A live funded deployment on
  Fuji, an Avalanche L1 or mainnet still needs operator keys, and an audit
  before any real value.

## Honest limits

- **On-chain authorization: classical on standard EVMs, post-quantum on a
  permissioned Avalanche L1.** Public EVMs (Ethereum, Avalanche Fuji and
  C-Chain) cannot verify ML-DSA-87 at a sane gas cost. There the gateway
  checks an ECDSA or ERC-1271 signature and commits the post-quantum intent
  on-chain as an audit record, with the post-quantum check done off-chain by
  the relayer. On a permissioned Avalanche L1 that adds the custom
  `IMlDsa87Verifier` Subnet-EVM precompile (`0x0300...0087`, specified below
  and in `contracts/AVALANCHE-L1-MLDSA87.md`), governance can enable
  `setOnChainPqPolicy(true, true)`, and the gateway then verifies FIPS 204
  ML-DSA-87 signatures directly on-chain against full 48-byte SHA-384 public
  key digests.
- **The Go precompile has not been compiled here.** Its `go test` suite needs
  a Go 1.23+ host with the Avalanche `subnet-evm` and `cloudflare/circl`
  modules. The on-chain behavior is tested instead through an in-process
  simulator backed by real OpenSSL 3.5 ML-DSA-87 (`npm run test:erc3643-l1`).
- **Unaudited.** The gateway contract, the Go precompile package and the
  module have had no third-party review.
- **Post-quantum guardian approvals are opt-in.** Governance binds each
  guardian's KEYflower fingerprint with `setGuardianPqIdentity` and turns on
  `setRequirePqApprovals(true)` to require ML-DSA-87-attested approvals
  (`approveWithPq` / `approveBySig`, for EOA guardians and ERC-1271 Safe
  multisigs alike). Until then a guardian's classical approval counts on its
  own. A plain `veto` always stays available as an emergency stop.
- **Keccak-256 is for EVM interop only.** It binds documents into EIP-712
  structs; it is not a KEYflower security primitive and not part of CNSA 2.0.

## The Fuji runbook, in brief

[`contracts/FUJI-RUNBOOK.md`](../../contracts/FUJI-RUNBOOK.md) deploys the
gateway next to real T-REX contracts on Fuji:

1. **Identities.** Plant a flower for the operator desk and one per guardian,
   and print each `bytes16` with `kf erc3643 info`. Check the local revocation
   list with `kf id crl verify`.
2. **Dry run.** `deploy-fuji.mjs --dry-run` checks addresses, scopes, the
   guardian threshold and fingerprint bindings against live Fuji, with no key
   and no broadcast.
3. **Deploy.** Either the full T-REX v4.1.6 suite plus ONCHAINID and the
   gateway, or the gateway attached to an existing T-REX token (whose owner
   then adds the gateway as agent and removes any old hot-key agents). With a
   Safe as governance, the governance calls are written to the manifest for
   the Safe to execute.
4. **Verify** the live deployment read-only (`--verify`), and the source on
   Snowtrace with the compiler settings the runbook lists.
5. **Run the desk and relayer:** `kf erc3643 serve` behind `kf mcp serve`,
   and the PQ-gated relayer, which checks the pinned operator and the live
   revocation list on every pass.
6. **Guardian approvals** with `kf erc3643 approve`, from EOAs or Safe
   multisigs; once the threshold and any delay are met, anyone calls
   `executeApproved`.
7. **Index and audit** with `kf erc3643 index` and `kf erc3643 audit`.
8. **Incident response:** any single guardian can `suspendOperator`,
   `revokePqIdentity`, `veto` or `pauseGateway` at once. Unpausing the
   gateway is a governance action.

Real T-REX behaves in ways worth knowing before a pilot: a new token starts
paused (send `UNPAUSE` through the gateway first), `MINT` and
`FORCED_TRANSFER` enforce KYC and compliance on-chain, and `RECOVER` needs the
token registered as an agent on its identity registry and the new wallet
registered as a management key on the investor's ONCHAINID.
