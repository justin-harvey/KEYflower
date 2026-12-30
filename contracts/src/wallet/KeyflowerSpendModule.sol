// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {PackedUserOperation} from "@openzeppelin/contracts/interfaces/draft-IERC4337.sol";
import {
    IERC7579Module,
    IERC7579Validator,
    IERC7579Execution,
    MODULE_TYPE_VALIDATOR,
    MODULE_TYPE_EXECUTOR,
    VALIDATION_FAILED
} from "@openzeppelin/contracts/interfaces/draft-IERC7579.sol";
import {IERC1271} from "@openzeppelin/contracts/interfaces/IERC1271.sol";
import {ECDSA} from "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";
import {EIP712} from "@openzeppelin/contracts/utils/cryptography/EIP712.sol";

/// @title KeyflowerSpendModule (KEYflower Agent Wallet M2)
/// @notice ERC-7579 validator + executor module that lets an AI agent spend from
/// an ERC-4337 smart account its owner controls, strictly within an owner-set
/// policy: per-asset per-tx and per-window caps (fixed, aligned windows), payee
/// allowlist, call allowlist (target + selector + max value), session expiry,
/// intent TTL, sequential nonces and a bound ML-DSA-87 identity
/// (`pqFingerprint`, with each intent committing to its PQ-signed
/// `keyflower/agent-spend/v1` document through `pqAttestation`).
///
/// One singleton instance serves many accounts. Every piece of state is keyed
/// by the account as the innermost mapping key, so the validation phase only
/// touches account-associated storage (ERC-7562).
///
/// Two ways to spend, one policy check (`_spend`):
///  * ERC-4337: a UserOp whose callData is
///      account.execute(0, abi.encodePacked(module, 0, executeUserOpSpend(intent, data)))
///    signed by the agent session key over EIP-712
///      SpendUserOperation(bytes32 intentId, bytes32 userOpHash)
///    (binding the gas fields, so a bundler cannot inflate fees). Validation
///    never reads TIMESTAMP (ERC-7562); time-based rules (TTL, windows) run in
///    the execution phase and the deadline / session expiry become `validUntil`.
///  * Relayer: anyone submits `executeSpend(intent, data, sig)` with the agent's
///    ECDSA signature over the EIP-712 SpendIntent digest (= the intent id).
///
/// Within limits the module executes through `executeFromExecutor`. Approvable
/// violations (over a cap, new payee, call value over max) become write-once
/// proposals the owner approves (as the account, or with an ERC-1271 signature)
/// and anyone then executes. Hard violations revert.
///
/// Agent Wallet M4: the owner can also decide a proposal (approve or deny) in a
/// way that cites a post-quantum document: `decideProposalWithPq` (as the
/// account) or `decideProposalBySig` (ERC-1271 over EIP-712
/// SpendDecision(account, intentId, approve, pqApprovalAttestation)) record the
/// attestation of the owner's ML-DSA-87-signed `keyflower/agent-spend-approval/v1`
/// document in `ProposalDecided`, so every decision links to the PQ approval
/// that authorized it. The ML-DSA-87 signature itself is checked off-chain (the
/// wallet desk and the decision relayer, both pinned to the owner's identity).
///
/// Account cap: `setAccountCap` bounds what ALL agents of the account together
/// spend of an asset per window. The per-agent budgets cannot do that: two agents
/// with 100 a day each can move 200. A spend past it becomes a proposal.
///
/// Kill switches (all called by the account itself): `suspendAgent`,
/// `revokePqFingerprint` (permanent), `setPaused`, or uninstall the module,
/// which bumps the account's generation and voids every session and proposal.
///
/// Mirrors `agent/wallet.mjs` (M1) exactly: EIP-712 domain and struct, intent
/// shapes, never-agent-callable selectors, verdict codes (`SPEND_VIOLATIONS`).
contract KeyflowerSpendModule is IERC7579Validator, EIP712 {
    // ------------------------------------------------------------------ types

    struct SpendIntent {
        address account;
        address agent;
        uint8 action; // 0 PAY, 1 TRANSFER, 2 CALL
        address asset; // native = address(0)
        address to; // payee (PAY / TRANSFER) or call target (CALL)
        uint256 amount; // native value for PAY / CALL, token amount for TRANSFER
        bytes4 selector; // CALL only: first 4 bytes of data
        bytes32 dataHash; // CALL only: keccak256(data)
        bytes32 pqAttestation; // keccak256(canonical PQ-signed spend document)
        uint64 nonce;
        uint64 deadline;
    }

    struct AssetBudget {
        address asset;
        uint256 perTx;
        uint256 perWindow;
        uint64 windowSeconds;
    }

    struct CallRule {
        address target;
        bytes4 selector;
        uint256 maxValue;
    }

    struct SessionConfig {
        bytes16 pqFingerprint;
        uint64 expiresAt;
        uint64 maxIntentTtl;
        bytes32 policyHash; // spendPolicyHash(policy) from agent/wallet.mjs (informational commitment)
        uint128 gasAllowance; // M7: wei of EntryPoint prefund agent UserOps may still commit (0 = no UserOp path)
        AssetBudget[] assets;
        address[] payees;
        CallRule[] calls;
    }

    struct Session {
        uint64 serial; // unique per account, never reused; keys this session's budgets / allowlists
        uint64 generation; // account generation at registration; uninstall voids older sessions
        uint64 expiresAt;
        uint64 maxIntentTtl;
        uint64 nonce; // next expected intent nonce; survives re-registration and uninstall
        bool active;
        bytes16 pqFingerprint;
        bytes32 policyHash;
        uint128 gasAllowance; // M7: remaining worst-case gas (wei) for agent UserOps; debited in validation
    }

    struct Budget {
        uint256 perTx;
        uint256 perWindow;
        uint256 spent; // within windowIndex
        uint64 windowSeconds; // 0 = asset not budgeted
        uint64 windowIndex; // floor(t / windowSeconds) of the last charge
    }

    struct CallPermission {
        bool allowed;
        uint256 maxValue;
    }

    enum ProposalStatus {
        None,
        Pending,
        Approved,
        Rejected,
        Executed
    }

    struct Proposal {
        ProposalStatus status;
        uint8 action;
        uint64 deadline;
        uint64 serial;
        address agent;
        address asset;
        address to;
        uint256 amount;
        bytes32 dataHash;
        uint256 violations;
    }

    // -------------------------------------------------------------- constants

    uint8 public constant ACTION_PAY = 0;
    uint8 public constant ACTION_TRANSFER = 1;
    uint8 public constant ACTION_CALL = 2;

    uint256 public constant MAX_CALL_DATA_BYTES = 8 * 1024;
    uint64 public constant MAX_INTENT_TTL_SECONDS = 7 days;
    uint64 public constant MIN_WINDOW_SECONDS = 60;
    uint64 public constant MAX_WINDOW_SECONDS = 366 days;
    uint256 public constant MAX_POLICY_ASSETS = 16;
    uint256 public constant MAX_POLICY_PAYEES = 256;
    uint256 public constant MAX_POLICY_CALLS = 64;

    bytes32 public constant SPEND_TYPEHASH = keccak256(
        "SpendIntent(address account,address agent,uint8 action,address asset,address to,uint256 amount,bytes4 selector,bytes32 dataHash,bytes32 pqAttestation,uint64 nonce,uint64 deadline)"
    );
    bytes32 public constant USEROP_TYPEHASH = keccak256("SpendUserOperation(bytes32 intentId,bytes32 userOpHash)");
    bytes32 public constant APPROVAL_TYPEHASH = keccak256("SpendApproval(address account,bytes32 intentId)");
    bytes32 public constant DECISION_TYPEHASH =
        keccak256("SpendDecision(address account,bytes32 intentId,bool approve,bytes32 pqApprovalAttestation)");
    /// F4: a decision signed by the account's scoped co-signer. The serial binds
    /// it to one registration, so rotating the co-signer voids its old signatures.
    bytes32 public constant COSIGNER_DECISION_TYPEHASH = keccak256(
        "SpendCoSignerDecision(address account,bytes32 intentId,bool approve,bytes32 pqApprovalAttestation,uint64 coSignerSerial)"
    );

    // Verdict bits: bit i = SPEND_VIOLATIONS[i] in agent/wallet.mjs. Bits 0-3
    // and 8 are off-chain only (chain / module are fixed by the EIP-712 domain,
    // account / agent by the signature and msg.sender, the reason lives in the
    // PQ document and is enforced by the relayer through pqAttestation).
    uint256 public constant V_SESSION_EXPIRED = 1 << 4;
    uint256 public constant V_DEADLINE_PASSED = 1 << 5;
    uint256 public constant V_DEADLINE_TOO_FAR = 1 << 6;
    uint256 public constant V_DEADLINE_AFTER_SESSION = 1 << 7;
    uint256 public constant V_NONCE_MISMATCH = 1 << 9;
    uint256 public constant V_CALL_NOT_ALLOWED = 1 << 10;
    uint256 public constant V_CALL_VALUE_OVER_MAX = 1 << 11;
    uint256 public constant V_PAYEE_NOT_ALLOWED = 1 << 12;
    uint256 public constant V_ASSET_NOT_ALLOWED = 1 << 13;
    uint256 public constant V_OVER_PER_TX = 1 << 14;
    uint256 public constant V_OVER_WINDOW = 1 << 15;
    uint256 public constant V_NO_SESSION = 1 << 16;
    uint256 public constant V_SESSION_SUSPENDED = 1 << 17;
    uint256 public constant V_PQ_REVOKED = 1 << 18;
    uint256 public constant V_ACCOUNT_PAUSED = 1 << 19;
    uint256 public constant V_PQ_ATTESTATION_MISSING = 1 << 20;
    uint256 public constant V_OVER_ACCOUNT_WINDOW = 1 << 21;

    /// Violations the owner may approve (mirrors `approvable: true` in M1).
    uint256 public constant APPROVABLE_MASK =
        V_CALL_VALUE_OVER_MAX | V_PAYEE_NOT_ALLOWED | V_OVER_PER_TX | V_OVER_WINDOW | V_OVER_ACCOUNT_WINDOW;

    // Selectors that grant a third party standing spending power. Never agent-callable.
    bytes4 internal constant SEL_APPROVE = bytes4(keccak256("approve(address,uint256)"));
    bytes4 internal constant SEL_INCREASE_ALLOWANCE = bytes4(keccak256("increaseAllowance(address,uint256)"));
    bytes4 internal constant SEL_SET_APPROVAL_FOR_ALL = bytes4(keccak256("setApprovalForAll(address,bool)"));
    bytes4 internal constant SEL_PERMIT =
        bytes4(keccak256("permit(address,address,uint256,uint256,uint8,bytes32,bytes32)"));
    bytes4 internal constant SEL_TRANSFER_FROM = bytes4(keccak256("transferFrom(address,address,uint256)"));
    bytes4 internal constant SEL_ERC20_TRANSFER = bytes4(keccak256("transfer(address,uint256)"));

    // ---------------------------------------------------------------- storage

    mapping(address account => uint64) public accountGeneration;
    mapping(address account => bool) internal _initialized;
    mapping(address account => uint64) internal _lastSerial;
    mapping(address account => bool) public paused;
    mapping(address agent => mapping(address account => Session)) internal _sessions;
    mapping(bytes16 pqFingerprint => mapping(address account => bool)) public pqRevoked;
    mapping(bytes32 serialAsset => mapping(address account => Budget)) internal _budgets;
    mapping(bytes32 serialPayee => mapping(address account => bool)) internal _payees;
    mapping(bytes32 serialCall => mapping(address account => CallPermission)) internal _calls;
    mapping(bytes32 intentId => mapping(address account => Proposal)) internal _proposals;

    /// F4: one decision co-signer per account. It can deny any proposal and
    /// approve only within a per-asset allowance the owner sets (debited by the
    /// proposal amount, never refilled except by the owner). It holds no power
    /// over the account itself, so a server can keep it instead of an owner key.
    struct CoSigner {
        address signer;
        uint64 serial;
        uint64 generation;
    }
    mapping(address account => CoSigner) internal _coSigners;
    mapping(bytes32 serialAsset => mapping(address account => uint256)) internal _coSignerAllowance;
    /// F3: paymasters the owner allows for agent UserOps (value = generation + 1).
    mapping(address paymaster => mapping(address account => uint64)) internal _agentPaymasters;
    /// Account cap per asset, shared by every agent (`perTx` is unused). Tied to no
    /// session and no generation: replacing a session or reinstalling the module
    /// neither lifts the cap nor resets what was spent under it.
    mapping(address asset => mapping(address account => Budget)) internal _accountCaps;

    // ----------------------------------------------------------------- events

    event ModuleInstalled(address indexed account, uint64 generation);
    event ModuleUninstalled(address indexed account, uint64 generation);
    event SessionSet(
        address indexed account,
        address indexed agent,
        bytes16 indexed pqFingerprint,
        uint64 serial,
        uint64 expiresAt,
        uint64 maxIntentTtl,
        bytes32 policyHash
    );
    event AgentSuspended(address indexed account, address indexed agent, bytes16 indexed pqFingerprint);
    event PqFingerprintRevoked(address indexed account, bytes16 indexed pqFingerprint);
    event AccountPaused(address indexed account, bool paused);
    /// M7: the owner set the agent's remaining UserOp gas allowance (absolute, wei).
    event GasAllowanceSet(address indexed account, address indexed agent, uint64 serial, uint128 gasAllowance);
    event SpendExecuted(
        address indexed account,
        address indexed agent,
        bytes32 indexed intentId,
        bytes16 pqFingerprint,
        uint8 action,
        address asset,
        address to,
        uint256 amount,
        bytes32 pqAttestation,
        uint64 nonce
    );
    event SpendProposed(
        address indexed account,
        address indexed agent,
        bytes32 indexed intentId,
        bytes16 pqFingerprint,
        uint256 violations,
        uint8 action,
        address asset,
        address to,
        uint256 amount,
        bytes32 pqAttestation,
        uint64 nonce,
        uint64 deadline
    );
    event ProposalApproved(address indexed account, bytes32 indexed intentId, address indexed agent, bool bySignature);
    event ProposalRejected(address indexed account, bytes32 indexed intentId, address indexed agent);
    /// M4: an owner decision that cites the owner's ML-DSA-87 approval document.
    event ProposalDecided(
        address indexed account, bytes32 indexed intentId, bool approve, bytes32 pqApprovalAttestation, bool bySignature
    );
    /// F4: the owner registered (signer != 0) or removed (signer == 0) the co-signer.
    event DecisionCoSignerSet(address indexed account, address indexed signer, uint64 serial);
    /// F3: the owner allowed (or disallowed) a paymaster for agent UserOps.
    event AgentPaymasterSet(address indexed account, address indexed paymaster, bool allowed);
    /// The owner set (or, with 0 and 0, removed) the cap all agents share for an asset.
    event AccountCapSet(address indexed account, address indexed asset, uint256 perWindow, uint64 windowSeconds);
    /// F4: the co-signer decided; `allowanceLeft` is its remaining approval budget for the asset.
    event ProposalDecidedByCoSigner(
        address indexed account, bytes32 indexed intentId, address indexed signer, uint64 serial, address asset, uint256 allowanceLeft
    );
    event ProposalExecuted(
        address indexed account,
        bytes32 indexed intentId,
        address indexed agent,
        uint8 action,
        address asset,
        address to,
        uint256 amount
    );

    // ----------------------------------------------------------------- errors

    error NotInitialized(address account);
    error NotAccount();
    error InvalidIntent();
    error InvalidUserOpCallData();
    error InvalidSessionConfig(uint8 code);
    error SpendRefused(uint256 violations);
    error BadAgentSignature();
    error BadOwnerSignature();
    error ProposalExists(bytes32 intentId);
    error ProposalNotPending(bytes32 intentId);
    error ProposalNotApproved(bytes32 intentId);
    error ProposalExpired(bytes32 intentId);
    error ApprovalVoid(bytes32 intentId, uint256 violations);
    error PqApprovalAttestationMissing();
    error TokenTransferFailed();
    error GasAllowanceExceeded(uint256 maxGasCost, uint256 gasAllowance);
    error PaymasterNotAllowed();
    error InvalidPaymaster();
    error InvalidAccountCap();
    error InvalidCoSignerConfig(uint8 code);
    error NoCoSigner(address account);
    error BadCoSignerSignature();
    error CoSignerAllowanceExceeded(address asset, uint256 amount, uint256 allowance);

    constructor() EIP712("KEYflower Spend Module", "1") {}

    // ------------------------------------------------------- ERC-7579 module

    function isModuleType(uint256 moduleTypeId) external pure returns (bool) {
        return moduleTypeId == MODULE_TYPE_VALIDATOR || moduleTypeId == MODULE_TYPE_EXECUTOR;
    }

    /// Installed once per module type (validator, executor); idempotent.
    function onInstall(bytes calldata) external {
        if (!_initialized[msg.sender]) {
            _initialized[msg.sender] = true;
            emit ModuleInstalled(msg.sender, accountGeneration[msg.sender]);
        }
    }

    /// Uninstalling either module type voids every session and pending proposal
    /// of the account (generation bump) and clears the pause flag. PQ
    /// revocations and agent nonces survive, so nothing old can ever replay.
    function onUninstall(bytes calldata) external {
        _initialized[msg.sender] = false;
        paused[msg.sender] = false;
        uint64 g = ++accountGeneration[msg.sender];
        emit ModuleUninstalled(msg.sender, g);
    }

    function isInitialized(address account) external view returns (bool) {
        return _initialized[account];
    }

    // --------------------------------------------- owner (account) controls

    /// Register or replace an agent session. Replacing a session starts fresh
    /// budgets and voids its pending proposals; the agent's nonce carries over.
    function setSession(address agent, SessionConfig calldata cfg) external {
        address account = msg.sender;
        if (!_initialized[account]) revert NotInitialized(account);
        if (agent == address(0) || agent == account || agent == address(this)) revert InvalidSessionConfig(1);
        if (cfg.pqFingerprint == bytes16(0)) revert InvalidSessionConfig(2);
        if (pqRevoked[cfg.pqFingerprint][account]) revert InvalidSessionConfig(3);
        if (cfg.expiresAt <= block.timestamp) revert InvalidSessionConfig(4);
        if (cfg.maxIntentTtl == 0 || cfg.maxIntentTtl > MAX_INTENT_TTL_SECONDS) revert InvalidSessionConfig(5);
        if (cfg.assets.length == 0 || cfg.assets.length > MAX_POLICY_ASSETS) revert InvalidSessionConfig(6);
        if (cfg.payees.length > MAX_POLICY_PAYEES) revert InvalidSessionConfig(11);
        if (cfg.calls.length > MAX_POLICY_CALLS) revert InvalidSessionConfig(14);
        if (agent == _liveCoSigner(account)) revert InvalidSessionConfig(19); // F4: never both roles

        uint64 serial = ++_lastSerial[account];
        Session storage s = _sessions[agent][account];
        s.serial = serial;
        s.generation = accountGeneration[account];
        s.expiresAt = cfg.expiresAt;
        s.maxIntentTtl = cfg.maxIntentTtl;
        s.active = true;
        s.pqFingerprint = cfg.pqFingerprint;
        s.policyHash = cfg.policyHash;
        s.gasAllowance = cfg.gasAllowance;

        for (uint256 i; i < cfg.assets.length; ++i) {
            AssetBudget calldata a = cfg.assets[i];
            if (a.asset == account || a.asset == address(this)) revert InvalidSessionConfig(7);
            Budget storage b = _budgets[_key(serial, a.asset)][account];
            if (b.windowSeconds != 0) revert InvalidSessionConfig(8);
            if (a.perTx == 0 || a.perTx > a.perWindow) revert InvalidSessionConfig(9);
            if (a.windowSeconds < MIN_WINDOW_SECONDS || a.windowSeconds > MAX_WINDOW_SECONDS) {
                revert InvalidSessionConfig(10);
            }
            b.perTx = a.perTx;
            b.perWindow = a.perWindow;
            b.windowSeconds = a.windowSeconds;
        }
        for (uint256 i; i < cfg.payees.length; ++i) {
            address p = cfg.payees[i];
            if (p == address(0) || p == account || p == address(this)) revert InvalidSessionConfig(12);
            bytes32 k = _key(serial, p);
            if (_payees[k][account]) revert InvalidSessionConfig(13);
            _payees[k][account] = true;
        }
        for (uint256 i; i < cfg.calls.length; ++i) {
            CallRule calldata c = cfg.calls[i];
            if (c.target == address(0) || c.target == account || c.target == address(this)) {
                revert InvalidSessionConfig(15);
            }
            if (_budgets[_key(serial, c.target)][account].windowSeconds != 0) revert InvalidSessionConfig(16);
            if (c.selector == bytes4(0) || _forbiddenSelector(c.selector)) revert InvalidSessionConfig(17);
            CallPermission storage cp = _calls[_callKey(serial, c.target, c.selector)][account];
            if (cp.allowed) revert InvalidSessionConfig(18);
            cp.allowed = true;
            cp.maxValue = c.maxValue;
        }
        emit SessionSet(account, agent, cfg.pqFingerprint, serial, cfg.expiresAt, cfg.maxIntentTtl, cfg.policyHash);
    }

    /// M7: set (not add) the remaining gas allowance of the agent's current
    /// session. Agent UserOps are paid from the account, so this, not the spend
    /// budget, bounds what a holder of the session key can burn in fees.
    function setGasAllowance(address agent, uint128 gasAllowance) external {
        Session storage s = _sessions[agent][msg.sender];
        if (s.serial == 0) revert InvalidSessionConfig(1);
        s.gasAllowance = gasAllowance;
        emit GasAllowanceSet(msg.sender, agent, s.serial, gasAllowance);
    }

    /// Cap what all agents of this account together spend of `asset` per window
    /// (fixed, aligned windows, like the session budgets); 0 and 0 removes it.
    /// Counting starts when the cap is set. A new amount for the same window
    /// length keeps the count; a new window length starts it again.
    function setAccountCap(address asset, uint256 perWindow, uint64 windowSeconds) external {
        address account = msg.sender;
        if (!_initialized[account]) revert NotInitialized(account);
        if (asset == account || asset == address(this)) revert InvalidAccountCap();
        if (
            perWindow == 0
                ? windowSeconds != 0
                : windowSeconds < MIN_WINDOW_SECONDS || windowSeconds > MAX_WINDOW_SECONDS
        ) revert InvalidAccountCap();
        Budget storage cap = _accountCaps[asset][account];
        if (cap.windowSeconds != windowSeconds) {
            cap.windowSeconds = windowSeconds;
            cap.windowIndex = 0;
            cap.spent = 0;
        }
        cap.perWindow = perWindow;
        emit AccountCapSet(account, asset, perWindow, windowSeconds);
    }

    /// F4: register (or, with signer == 0 and no assets, remove) the account's
    /// decision co-signer, with an absolute per-asset approval allowance. Each
    /// call starts a new serial: earlier allowances and signatures are void.
    function setDecisionCoSigner(address signer, address[] calldata assets, uint256[] calldata allowances) external {
        address account = msg.sender;
        if (!_initialized[account]) revert NotInitialized(account);
        if (assets.length != allowances.length || assets.length > MAX_POLICY_ASSETS) revert InvalidCoSignerConfig(1);
        if (signer == address(0) ? assets.length != 0 : assets.length == 0) revert InvalidCoSignerConfig(1);
        if (signer == account || signer == address(this)) revert InvalidCoSignerConfig(2);
        if (signer != address(0) && _sessions[signer][account].serial != 0) revert InvalidCoSignerConfig(3); // was an agent
        uint64 serial = ++_lastSerial[account];
        _coSigners[account] = CoSigner(signer, serial, accountGeneration[account]);
        for (uint256 i; i < assets.length; ++i) {
            if (assets[i] == account || assets[i] == address(this)) revert InvalidCoSignerConfig(4);
            if (allowances[i] == 0) revert InvalidCoSignerConfig(5);
            bytes32 k = _key(serial, assets[i]);
            if (_coSignerAllowance[k][account] != 0) revert InvalidCoSignerConfig(6); // duplicate asset
            _coSignerAllowance[k][account] = allowances[i];
        }
        emit DecisionCoSignerSet(account, signer, serial);
    }

    /// F3: allow (or disallow) a paymaster for this account's agent UserOps.
    /// Allow only a pure sponsor: a paymaster's postOp can charge the account
    /// outside every spend budget (for example an ERC-20 paymaster pulling a
    /// token allowance the owner granted elsewhere). Sponsored ops still debit
    /// the session's gas allowance (incl. the paymaster's gas limits), so a
    /// leaked session key cannot drain the sponsor either. Uninstall voids it.
    function setAgentPaymaster(address paymaster, bool allowed) external {
        address account = msg.sender;
        if (!_initialized[account]) revert NotInitialized(account);
        if (paymaster == address(0) || paymaster == account || paymaster == address(this)) revert InvalidPaymaster();
        _agentPaymasters[paymaster][account] = allowed ? accountGeneration[account] + 1 : 0;
        emit AgentPaymasterSet(account, paymaster, allowed);
    }

    function isAgentPaymaster(address account, address paymaster) public view returns (bool) {
        return _initialized[account] && _agentPaymasters[paymaster][account] == accountGeneration[account] + 1;
    }

    function suspendAgent(address agent) external {
        Session storage s = _sessions[agent][msg.sender];
        s.active = false;
        emit AgentSuspended(msg.sender, agent, s.pqFingerprint);
    }

    /// Permanent for this account: every session bound to the fingerprint stops.
    function revokePqFingerprint(bytes16 pqFingerprint) external {
        pqRevoked[pqFingerprint][msg.sender] = true;
        emit PqFingerprintRevoked(msg.sender, pqFingerprint);
    }

    function setPaused(bool isPaused) external {
        paused[msg.sender] = isPaused;
        emit AccountPaused(msg.sender, isPaused);
    }

    // ------------------------------------------------------------- ERC-4337

    /// M7: the agent's UserOp is paid by the account, and its gas fields are
    /// chosen by whoever holds the session key. So validation also (a) refuses a
    /// paymaster the owner did not allow (F3: setAgentPaymaster), (b) debits the
    /// worst-case prefund (maxGasCost: every gas limit incl. the paymaster's,
    /// times maxFeePerGas) from the session's gas allowance, a write to account-associated storage
    /// that persists even when execution later reverts, and (c) returns a
    /// validAfter / validUntil window equal to the execution-phase TTL and
    /// session-expiry checks, so an op those would refuse fails validation
    /// (free for the account) instead of reverting in execution (paid).
    function validateUserOp(PackedUserOperation calldata userOp, bytes32 userOpHash)
        external
        returns (uint256)
    {
        address account = msg.sender;
        if (userOp.sender != account) revert NotAccount();
        uint256 pmLen = userOp.paymasterAndData.length;
        if (pmLen != 0 && (pmLen < 52 || !isAgentPaymaster(account, address(bytes20(userOp.paymasterAndData[0:20]))))) {
            revert PaymasterNotAllowed();
        }
        (SpendIntent memory it, bytes memory data) = _decodeUserOpSpend(userOp.callData);
        if (it.account != account) revert NotAccount();
        if (!_shapeOk(it, data)) revert InvalidIntent();

        // Time-free subset of the policy (no TIMESTAMP in validation, ERC-7562).
        Session storage s = _sessions[it.agent][account];
        uint256 v = _liveMask(s, account);
        if (v == 0) {
            if (it.nonce != s.nonce) v |= V_NONCE_MISMATCH;
            if (it.pqAttestation == bytes32(0)) v |= V_PQ_ATTESTATION_MISSING;
            if (it.deadline > s.expiresAt) v |= V_DEADLINE_AFTER_SESSION;
            v |= _policyMask(it, s.serial, account);
        }
        if (v & ~APPROVABLE_MASK != 0) revert SpendRefused(v);

        (address signer, ECDSA.RecoverError err,) =
            ECDSA.tryRecover(hashUserOpSpend(_intentId(it), userOpHash), userOp.signature);
        if (err != ECDSA.RecoverError.NoError || signer != it.agent) return VALIDATION_FAILED;

        uint256 cost = maxGasCost(userOp);
        uint256 left = s.gasAllowance;
        if (cost > left) revert GasAllowanceExceeded(cost, left);
        s.gasAllowance = uint128(left - cost);

        // Execution refuses now >= expiresAt (SESSION_EXPIRED), now > deadline
        // (DEADLINE_PASSED) and now < deadline - maxIntentTtl (DEADLINE_TOO_FAR);
        // the EntryPoint refuses now > validUntil and now < validAfter.
        uint256 validUntil = it.deadline < s.expiresAt - 1 ? it.deadline : s.expiresAt - 1;
        uint256 validAfter = it.deadline > s.maxIntentTtl ? it.deadline - s.maxIntentTtl : 0;
        if (validUntil > type(uint48).max) validUntil = type(uint48).max;
        if (validAfter > type(uint48).max) validAfter = type(uint48).max;
        return (validUntil << 160) | (validAfter << 208); // sigFailed = 0
    }

    /// M7: the most an agent UserOp can cost (the EntryPoint v0.7 required
    /// prefund; the actual charge is never higher). F3: with a paymaster the
    /// sponsor pays it, and its verification + postOp gas limits count too.
    function maxGasCost(PackedUserOperation calldata userOp) public pure returns (uint256) {
        uint256 limits = uint256(userOp.accountGasLimits);
        uint256 gas = (limits >> 128) + uint128(limits) + userOp.preVerificationGas;
        if (userOp.paymasterAndData.length >= 52) {
            gas += uint128(bytes16(userOp.paymasterAndData[20:36])) + uint128(bytes16(userOp.paymasterAndData[36:52]));
        }
        return gas * uint128(uint256(userOp.gasFees));
    }

    /// Session keys never sign ERC-1271 messages for the account (that would
    /// let an agent mint Permit2 / off-chain approvals outside every budget).
    function isValidSignatureWithSender(address, bytes32, bytes calldata) external pure returns (bytes4) {
        return 0xffffffff;
    }

    /// Execution half of an agent UserOp: the account calls this from its own
    /// `execute`, after `validateUserOp` checked the agent's signature.
    function executeUserOpSpend(SpendIntent calldata it, bytes calldata data)
        external
        returns (bytes32 id, bool executed)
    {
        if (msg.sender != it.account) revert NotAccount();
        return _spend(it, data, _intentId(it));
    }

    // -------------------------------------------------------------- relayer

    /// Anyone may submit an agent-signed intent (gas paid by the submitter).
    function executeSpend(SpendIntent calldata it, bytes calldata data, bytes calldata agentSignature)
        external
        returns (bytes32 id, bool executed)
    {
        id = _intentId(it);
        (address signer, ECDSA.RecoverError err,) = ECDSA.tryRecover(id, agentSignature);
        if (err != ECDSA.RecoverError.NoError || signer != it.agent) revert BadAgentSignature();
        return _spend(it, data, id);
    }

    // ----------------------------------------------------------- proposals

    function approveProposal(bytes32 intentId) external {
        _approve(msg.sender, intentId, false);
    }

    /// Owner approval by signature: the account's own ERC-1271 check decides.
    function approveProposalBySig(address account, bytes32 intentId, bytes calldata ownerSignature) external {
        bytes32 digest = hashApproval(account, intentId);
        bool ok;
        try IERC1271(account).isValidSignature(digest, ownerSignature) returns (bytes4 magic) {
            ok = magic == IERC1271.isValidSignature.selector;
        } catch {}
        if (!ok) revert BadOwnerSignature();
        _approve(account, intentId, true);
    }

    function rejectProposal(bytes32 intentId) external {
        _reject(msg.sender, intentId);
    }

    /// M4: approve or deny as the account, citing the owner's PQ approval document.
    function decideProposalWithPq(bytes32 intentId, bool approve, bytes32 pqApprovalAttestation) external {
        _decide(msg.sender, intentId, approve, pqApprovalAttestation, false);
    }

    /// M4: approve or deny by the owner's signature (the account's own ERC-1271
    /// check decides) over SpendDecision(account, intentId, approve, pqApprovalAttestation).
    function decideProposalBySig(
        address account,
        bytes32 intentId,
        bool approve,
        bytes32 pqApprovalAttestation,
        bytes calldata ownerSignature
    ) external {
        bytes32 digest = hashDecision(account, intentId, approve, pqApprovalAttestation);
        bool ok;
        try IERC1271(account).isValidSignature(digest, ownerSignature) returns (bytes4 magic) {
            ok = magic == IERC1271.isValidSignature.selector;
        } catch {}
        if (!ok) revert BadOwnerSignature();
        _decide(account, intentId, approve, pqApprovalAttestation, true);
    }

    /// F4: approve or deny by the account's co-signer (plain ECDSA over
    /// SpendCoSignerDecision). DENY is always allowed; APPROVE debits the
    /// proposal amount from the co-signer's allowance for that asset.
    function decideProposalByCoSigner(
        address account,
        bytes32 intentId,
        bool approve,
        bytes32 pqApprovalAttestation,
        bytes calldata signature
    ) external {
        CoSigner memory cs = _coSigners[account];
        if (_liveCoSigner(account) == address(0)) revert NoCoSigner(account);
        bytes32 digest = hashCoSignerDecision(account, intentId, approve, pqApprovalAttestation, cs.serial);
        (address rec, ECDSA.RecoverError err,) = ECDSA.tryRecover(digest, signature);
        if (err != ECDSA.RecoverError.NoError || rec != cs.signer) revert BadCoSignerSignature();
        _decide(account, intentId, approve, pqApprovalAttestation, true);
        Proposal storage p = _proposals[intentId][account];
        uint256 left = _coSignerAllowance[_key(cs.serial, p.asset)][account];
        if (approve) {
            if (p.amount == 0 || p.amount > left) revert CoSignerAllowanceExceeded(p.asset, p.amount, left);
            left -= p.amount;
            _coSignerAllowance[_key(cs.serial, p.asset)][account] = left;
        }
        emit ProposalDecidedByCoSigner(account, intentId, cs.signer, cs.serial, p.asset, left);
    }

    /// Anyone may execute an approved proposal, while the agent's session (the
    /// same one that proposed it) is still live and before its deadline.
    function executeApproved(address account, bytes32 intentId, bytes calldata data) external {
        Proposal storage p = _proposals[intentId][account];
        if (p.status != ProposalStatus.Approved) revert ProposalNotApproved(intentId);
        if (block.timestamp > p.deadline) revert ProposalExpired(intentId);
        Session storage s = _sessions[p.agent][account];
        uint256 v = _liveMask(s, account);
        if (s.serial != p.serial) v |= V_NO_SESSION;
        if (v != 0) revert ApprovalVoid(intentId, v);
        if (p.action == ACTION_CALL ? keccak256(data) != p.dataHash : data.length != 0) revert InvalidIntent();

        p.status = ProposalStatus.Executed;
        _charge(account, p.serial, p.asset, p.amount);
        emit ProposalExecuted(account, intentId, p.agent, p.action, p.asset, p.to, p.amount);
        _execute(account, p.action, p.asset, p.to, p.amount, data);
    }

    // ---------------------------------------------------------------- views

    function DOMAIN_SEPARATOR() external view returns (bytes32) {
        return _domainSeparatorV4();
    }

    /// EIP-712 SpendIntent digest: the intent id and what the relayer path's agent signs.
    function hashSpendIntent(SpendIntent calldata it) external view returns (bytes32) {
        return _intentId(it);
    }

    function hashUserOpSpend(bytes32 intentId_, bytes32 userOpHash) public view returns (bytes32) {
        return _hashTypedDataV4(keccak256(abi.encode(USEROP_TYPEHASH, intentId_, userOpHash)));
    }

    function hashApproval(address account, bytes32 intentId_) public view returns (bytes32) {
        return _hashTypedDataV4(keccak256(abi.encode(APPROVAL_TYPEHASH, account, intentId_)));
    }

    function hashDecision(address account, bytes32 intentId_, bool approve, bytes32 pqApprovalAttestation)
        public
        view
        returns (bytes32)
    {
        return _hashTypedDataV4(
            keccak256(abi.encode(DECISION_TYPEHASH, account, intentId_, approve, pqApprovalAttestation))
        );
    }

    function hashCoSignerDecision(
        address account,
        bytes32 intentId_,
        bool approve,
        bytes32 pqApprovalAttestation,
        uint64 coSignerSerial
    ) public view returns (bytes32) {
        return _hashTypedDataV4(
            keccak256(
                abi.encode(COSIGNER_DECISION_TYPEHASH, account, intentId_, approve, pqApprovalAttestation, coSignerSerial)
            )
        );
    }

    /// F4: the live co-signer (zero if none, or registered before the last uninstall).
    function getCoSigner(address account) external view returns (address signer, uint64 serial) {
        signer = _liveCoSigner(account);
        serial = signer == address(0) ? 0 : _coSigners[account].serial;
    }

    function coSignerAllowance(address account, address asset) external view returns (uint256) {
        if (_liveCoSigner(account) == address(0)) return 0;
        return _coSignerAllowance[_key(_coSigners[account].serial, asset)][account];
    }

    function _liveCoSigner(address account) internal view returns (address) {
        CoSigner storage cs = _coSigners[account];
        if (!_initialized[account] || cs.generation != accountGeneration[account]) return address(0);
        return cs.signer;
    }

    /// The on-chain verdict for an intent right now (bit i = SPEND_VIOLATIONS[i]).
    /// 0 = executes; only APPROVABLE_MASK bits = becomes a proposal; else refused.
    /// Reverts InvalidIntent for a malformed intent, like normalizeSpendFields throws.
    function previewSpend(SpendIntent calldata it, bytes calldata data) external view returns (uint256) {
        if (!_shapeOk(it, data)) revert InvalidIntent();
        return _evaluate(it);
    }

    function getSession(address account, address agent) external view returns (Session memory) {
        return _sessions[agent][account];
    }

    /// Budget of `asset` under the agent's current session, with the amount
    /// spent in the window that contains the current block.
    function getBudget(address account, address agent, address asset)
        external
        view
        returns (uint256 perTx, uint256 perWindow, uint64 windowSeconds, uint256 spentThisWindow)
    {
        Budget storage b = _budgets[_key(_sessions[agent][account].serial, asset)][account];
        return (b.perTx, b.perWindow, b.windowSeconds, _usedNow(b));
    }

    /// The cap all agents share for `asset` (0, 0, 0 = none), with the amount
    /// they spent together in the window that contains the current block.
    function getAccountCap(address account, address asset)
        external
        view
        returns (uint256 perWindow, uint64 windowSeconds, uint256 spentThisWindow)
    {
        Budget storage cap = _accountCaps[asset][account];
        return (cap.perWindow, cap.windowSeconds, _usedNow(cap));
    }

    function isPayeeAllowed(address account, address agent, address payee) external view returns (bool) {
        return _payees[_key(_sessions[agent][account].serial, payee)][account];
    }

    function getCallRule(address account, address agent, address target, bytes4 selector)
        external
        view
        returns (bool allowed, uint256 maxValue)
    {
        CallPermission storage c = _calls[_callKey(_sessions[agent][account].serial, target, selector)][account];
        return (c.allowed, c.maxValue);
    }

    function getProposal(address account, bytes32 intentId_) external view returns (Proposal memory) {
        return _proposals[intentId_][account];
    }

    // ------------------------------------------------------------- internal

    function _spend(SpendIntent memory it, bytes memory data, bytes32 id) internal returns (bytes32, bool) {
        if (!_shapeOk(it, data)) revert InvalidIntent();
        uint256 v = _evaluate(it);
        if (v & ~APPROVABLE_MASK != 0) revert SpendRefused(v);

        Session storage s = _sessions[it.agent][it.account];
        s.nonce = it.nonce + 1;

        if (v == 0) {
            _charge(it.account, s.serial, it.asset, it.amount);
            emit SpendExecuted(
                it.account, it.agent, id, s.pqFingerprint, it.action, it.asset, it.to, it.amount, it.pqAttestation, it.nonce
            );
            _execute(it.account, it.action, it.asset, it.to, it.amount, data);
            return (id, true);
        }

        Proposal storage p = _proposals[id][it.account];
        if (p.status != ProposalStatus.None) revert ProposalExists(id); // write-once
        p.status = ProposalStatus.Pending;
        p.action = it.action;
        p.deadline = it.deadline;
        p.serial = s.serial;
        p.agent = it.agent;
        p.asset = it.asset;
        p.to = it.to;
        p.amount = it.amount;
        p.dataHash = it.dataHash;
        p.violations = v;
        emit SpendProposed(
            it.account,
            it.agent,
            id,
            s.pqFingerprint,
            v,
            it.action,
            it.asset,
            it.to,
            it.amount,
            it.pqAttestation,
            it.nonce,
            it.deadline
        );
        return (id, false);
    }

    function _approve(address account, bytes32 id, bool bySig) internal {
        Proposal storage p = _proposals[id][account];
        if (p.status != ProposalStatus.Pending) revert ProposalNotPending(id);
        if (block.timestamp > p.deadline) revert ProposalExpired(id);
        p.status = ProposalStatus.Approved;
        emit ProposalApproved(account, id, p.agent, bySig);
    }

    function _reject(address account, bytes32 id) internal {
        Proposal storage p = _proposals[id][account];
        if (p.status != ProposalStatus.Pending && p.status != ProposalStatus.Approved) {
            revert ProposalNotPending(id);
        }
        p.status = ProposalStatus.Rejected;
        emit ProposalRejected(account, id, p.agent);
    }

    function _decide(address account, bytes32 id, bool approve, bytes32 pqApprovalAttestation, bool bySig) internal {
        if (pqApprovalAttestation == bytes32(0)) revert PqApprovalAttestationMissing();
        if (approve) _approve(account, id, bySig);
        else _reject(account, id);
        emit ProposalDecided(account, id, approve, pqApprovalAttestation, bySig);
    }

    function _execute(address account, uint8 action, address asset, address to, uint256 amount, bytes memory data)
        internal
    {
        address target = to;
        uint256 value = amount;
        bytes memory callData = data;
        if (action == ACTION_TRANSFER) {
            target = asset;
            value = 0;
            callData = abi.encodeWithSelector(SEL_ERC20_TRANSFER, to, amount);
        }
        bytes[] memory ret = IERC7579Execution(account).executeFromExecutor(
            bytes32(0), abi.encodePacked(target, value, callData)
        );
        if (action == ACTION_TRANSFER) {
            bytes memory r = ret.length == 1 ? ret[0] : bytes("");
            bool ok = r.length == 0 ? target.code.length != 0 : (r.length == 32 && abi.decode(r, (bool)));
            if (!ok) revert TokenTransferFailed();
        }
    }

    function _evaluate(SpendIntent memory it) internal view returns (uint256 v) {
        Session storage s = _sessions[it.agent][it.account];
        v = _liveMask(s, it.account);
        if (v & V_NO_SESSION != 0) return v;
        uint256 nowTs = block.timestamp;
        if (nowTs >= s.expiresAt) v |= V_SESSION_EXPIRED;
        if (it.deadline < nowTs) v |= V_DEADLINE_PASSED;
        if (it.deadline > nowTs + s.maxIntentTtl) v |= V_DEADLINE_TOO_FAR;
        if (it.deadline > s.expiresAt) v |= V_DEADLINE_AFTER_SESSION;
        if (it.pqAttestation == bytes32(0)) v |= V_PQ_ATTESTATION_MISSING;
        if (it.nonce != s.nonce) v |= V_NONCE_MISMATCH;
        v |= _policyMask(it, s.serial, it.account);
        if (it.amount != 0) {
            if (_overWindow(_budgets[_key(s.serial, it.asset)][it.account], it.amount)) v |= V_OVER_WINDOW;
            if (_overWindow(_accountCaps[it.asset][it.account], it.amount)) v |= V_OVER_ACCOUNT_WINDOW;
        }
    }

    // Time-free policy checks (shared by validation and execution).
    function _policyMask(SpendIntent memory it, uint64 serial, address account) internal view returns (uint256 v) {
        if (it.action == ACTION_CALL) {
            CallPermission storage c = _calls[_callKey(serial, it.to, it.selector)][account];
            if (!c.allowed) v |= V_CALL_NOT_ALLOWED;
            else if (it.amount > c.maxValue) v |= V_CALL_VALUE_OVER_MAX;
        } else if (!_payees[_key(serial, it.to)][account]) {
            v |= V_PAYEE_NOT_ALLOWED;
        }
        if (it.amount != 0) {
            Budget storage b = _budgets[_key(serial, it.asset)][account];
            if (b.windowSeconds == 0) v |= V_ASSET_NOT_ALLOWED;
            else if (it.amount > b.perTx) v |= V_OVER_PER_TX;
        }
    }

    function _liveMask(Session storage s, address account) internal view returns (uint256 v) {
        if (s.serial == 0 || !_initialized[account] || s.generation != accountGeneration[account]) {
            v |= V_NO_SESSION;
        } else {
            if (!s.active) v |= V_SESSION_SUSPENDED;
            if (pqRevoked[s.pqFingerprint][account]) v |= V_PQ_REVOKED;
        }
        if (paused[account]) v |= V_ACCOUNT_PAUSED;
    }

    function _charge(address account, uint64 serial, address asset, uint256 amount) internal {
        if (amount == 0) return;
        _add(_budgets[_key(serial, asset)][account], amount);
        _add(_accountCaps[asset][account], amount);
    }

    function _add(Budget storage b, uint256 amount) internal {
        if (b.windowSeconds == 0) return;
        uint64 idx = uint64(block.timestamp / b.windowSeconds);
        if (idx != b.windowIndex) {
            b.windowIndex = idx;
            b.spent = 0;
        }
        b.spent += amount;
    }

    function _overWindow(Budget storage b, uint256 amount) internal view returns (bool) {
        if (b.windowSeconds == 0) return false;
        return amount > b.perWindow || _usedNow(b) > b.perWindow - amount;
    }

    function _usedNow(Budget storage b) internal view returns (uint256) {
        if (b.windowSeconds == 0) return 0;
        return uint64(block.timestamp / b.windowSeconds) == b.windowIndex ? b.spent : 0;
    }

    // Mirrors normalizeSpendFields in agent/wallet.mjs.
    function _shapeOk(SpendIntent memory it, bytes memory data) internal view returns (bool) {
        address self = address(this);
        if (it.account == address(0) || it.agent == address(0) || it.to == address(0) || it.deadline == 0) {
            return false;
        }
        if (it.account == self || it.agent == it.account || it.agent == self) return false;
        if (it.to == it.account || it.to == self) return false;
        if (it.action == ACTION_PAY || it.action == ACTION_TRANSFER) {
            if (it.amount == 0 || data.length != 0 || it.selector != bytes4(0) || it.dataHash != bytes32(0)) {
                return false;
            }
            if (it.action == ACTION_PAY) return it.asset == address(0);
            return it.asset != address(0) && it.to != it.asset;
        }
        if (it.action != ACTION_CALL) return false;
        if (it.asset != address(0) || data.length < 4 || data.length > MAX_CALL_DATA_BYTES) return false;
        bytes4 sel;
        assembly ("memory-safe") {
            sel := mload(add(data, 0x20))
        }
        if (sel != it.selector || keccak256(data) != it.dataHash) return false;
        return !_forbiddenSelector(sel);
    }

    function _forbiddenSelector(bytes4 sel) internal pure returns (bool) {
        return sel == SEL_APPROVE || sel == SEL_INCREASE_ALLOWANCE || sel == SEL_SET_APPROVAL_FOR_ALL
            || sel == SEL_PERMIT || sel == SEL_TRANSFER_FROM;
    }

    function _intentId(SpendIntent memory it) internal view returns (bytes32) {
        return _hashTypedDataV4(
            keccak256(
                abi.encode(
                    SPEND_TYPEHASH,
                    it.account,
                    it.agent,
                    it.action,
                    it.asset,
                    it.to,
                    it.amount,
                    it.selector,
                    it.dataHash,
                    it.pqAttestation,
                    it.nonce,
                    it.deadline
                )
            )
        );
    }

    // userOp.callData = execute(bytes32(0), abi.encodePacked(address(this), uint256(0),
    //                     executeUserOpSpend(SpendIntent, bytes)))
    function _decodeUserOpSpend(bytes calldata cd) internal view returns (SpendIntent memory, bytes memory) {
        if (cd.length < 68 || bytes4(cd[0:4]) != IERC7579Execution.execute.selector) revert InvalidUserOpCallData();
        bytes calldata args = cd[4:];
        if (bytes32(args[0:32]) != bytes32(0)) revert InvalidUserOpCallData(); // single call, default exec type
        uint256 off = uint256(bytes32(args[32:64]));
        uint256 len = uint256(bytes32(args[off:off + 32]));
        bytes calldata exec = args[off + 32:off + 32 + len];
        if (exec.length < 56 || address(bytes20(exec[0:20])) != address(this) || uint256(bytes32(exec[20:52])) != 0) {
            revert InvalidUserOpCallData();
        }
        bytes calldata inner = exec[52:];
        if (bytes4(inner[0:4]) != this.executeUserOpSpend.selector) revert InvalidUserOpCallData();
        return abi.decode(inner[4:], (SpendIntent, bytes));
    }

    function _key(uint64 serial, address a) internal pure returns (bytes32) {
        return keccak256(abi.encode(serial, a));
    }

    function _callKey(uint64 serial, address target, bytes4 selector) internal pure returns (bytes32) {
        return keccak256(abi.encode(serial, target, selector));
    }
}
