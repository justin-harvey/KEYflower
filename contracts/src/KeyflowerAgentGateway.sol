// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {IERC3643Agentable} from "./interfaces/IERC3643Agentable.sol";
import {IERC1271} from "./interfaces/IERC1271.sol";

/// @title KEYflower Agent Gateway for ERC-3643 tokens
/// @notice Holds the ERC-3643 agent role on behalf of AI agents ("operators").
/// An operator never touches the token. It submits an EIP-712 AgentIntent that
/// commits (via `pqAttestation`) to a KEYflower ML-DSA-87-signed intent document
/// carrying the full intent, the agent's reason and its evidence digests. Each
/// operator key is bound to one KEYflower post-quantum fingerprint, so the event
/// log ties every action to a pinned PQ identity that auditors verify off-chain
/// (agent/erc3643.mjs: verifyAgentIntent + matchExecutedEvent).
///
/// Safety model
///  - Deny by default: an operator can do only the actions in its scope bitmask,
///    on allow-listed tokens, within per-window call and amount budgets, before
///    its expiry, with strictly sequential nonces.
///  - Containment actions (freeze, partial freeze, pause) may run immediately.
///  - Release actions (unfreeze, unpause) need guardian approval by default.
///  - Value actions (forced transfer, mint, burn, wallet recovery) ALWAYS need
///    `approvalThreshold` guardian approvals and wait out a delay; governance
///    cannot turn that off. No agent moves value without humans.
///  - Fail closed: any single guardian can suspend an operator, revoke a PQ
///    fingerprint for good, veto a proposal, or pause the whole gateway. A
///    suspended or revoked operator's pending proposals can no longer execute.
///    Granting is slow (governance); stopping is fast (any guardian).
/// @dev The EVM cannot verify ML-DSA-87 cheaply, so on-chain authorisation is
/// classical ECDSA; the PQ leg is an audit commitment, not on-chain PQ security.
contract KeyflowerAgentGateway {
    // ------------------------------------------------------------------ types

    enum Action {
        FreezeAddress, // 0 containment
        UnfreezeAddress, // 1 release
        FreezePartial, // 2 containment
        UnfreezePartial, // 3 release
        Pause, // 4 containment
        Unpause, // 5 release
        ForcedTransfer, // 6 value
        Mint, // 7 value
        Burn, // 8 value
        Recover // 9 value
    }

    uint8 public constant ACTION_COUNT = 10;

    struct AgentIntent {
        address token;
        uint8 action;
        address from;
        address to;
        uint256 amount;
        address onchainId;
        bytes32 pqAttestation;
        uint64 nonce;
        uint64 deadline;
    }

    struct Operator {
        bool active;
        bytes16 pqFingerprint;
        uint16 scopes; // bit i set => Action(i) allowed
        uint64 expiresAt; // 0 = no expiry
        uint64 nonce;
        uint64 windowSeconds;
        uint32 maxCallsPerWindow;
        uint256 maxAmountPerWindow;
        uint64 windowStart;
        uint32 windowCalls;
        uint256 windowAmount;
    }

    struct ActionPolicy {
        bool needsApproval;
        uint64 delay; // seconds after the threshold is reached
    }

    enum Status {
        None,
        Pending,
        Executed,
        Vetoed
    }

    enum GuardianDecision {
        Approve, // 0
        Veto // 1
    }

    struct GuardianApproval {
        address guardian;
        bytes32 intentId;
        uint8 decision;
        bytes32 pqApprovalAttestation;
        uint64 deadline;
    }

    struct Proposal {
        AgentIntent intent;
        address operator;
        bytes16 pqFingerprint;
        uint64 createdAt;
        uint64 approvedAt;
        uint64 expiresAt;
        uint8 approvals;
        uint8 pqApprovals;
        Status status;
    }

    // -------------------------------------------------------------- constants

    bytes32 public constant INTENT_TYPEHASH = keccak256(
        "AgentIntent(address token,uint8 action,address from,address to,uint256 amount,address onchainId,bytes32 pqAttestation,uint64 nonce,uint64 deadline)"
    );
    bytes32 public constant APPROVAL_TYPEHASH = keccak256(
        "GuardianApproval(address guardian,bytes32 intentId,uint8 decision,bytes32 pqApprovalAttestation,uint64 deadline)"
    );
    bytes4 public constant ERC1271_MAGIC = IERC1271.isValidSignature.selector;
    bytes32 private constant DOMAIN_TYPEHASH =
        keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)");
    bytes32 private constant NAME_HASH = keccak256("KEYflower Agent Gateway");
    bytes32 private constant VERSION_HASH = keccak256("1");
    uint256 private constant HALF_N = 0x7fffffffffffffffffffffffffffffff5d576e7357a4501ddfe92f46681b20a0;
    uint16 private constant VALUE_ACTIONS = (uint16(1) << 6) | (uint16(1) << 7) | (uint16(1) << 8) | (uint16(1) << 9);

    // ------------------------------------------------------------------ state

    address public governance;
    address public pendingGovernance;
    mapping(address => bool) public isGuardian;
    mapping(address => bytes16) public guardianPqFingerprint;
    mapping(bytes16 => address) public guardianOfFingerprint;
    uint8 public guardianCount;
    uint8 public approvalThreshold;
    uint64 public thresholdLoweredAt;
    bool public requirePqApprovals;
    bool public gatewayPaused;
    uint64 public proposalTtl = 3 days;

    mapping(address => bool) public tokenAllowed;
    mapping(address => Operator) private _operators;
    mapping(bytes16 => address) public operatorOfFingerprint;
    mapping(bytes16 => bool) public pqRevoked;
    ActionPolicy[10] private _policy;
    mapping(bytes32 => Proposal) private _proposals;
    mapping(bytes32 => mapping(address => bool)) public hasApproved;
    mapping(bytes32 => mapping(address => bytes32)) public approvalPqAttestation;
    mapping(bytes32 => mapping(address => bytes16)) public approvalPqFingerprint;
    mapping(bytes32 => bytes32) public vetoPqAttestation;
    mapping(bytes32 => bytes16) public vetoPqFingerprint;
    uint256 private _lock = 1;

    // ----------------------------------------------------------------- events

    event GovernanceTransferStarted(address indexed current, address indexed pending);
    event GovernanceTransferred(address indexed previous, address indexed current);
    event GuardianSet(address indexed guardian, bool enabled);
    event GuardianPqIdentitySet(address indexed guardian, bytes16 indexed pqFingerprint);
    event RequirePqApprovalsSet(bool required);
    event ApprovalThresholdSet(uint8 threshold);
    event TokenAllowed(address indexed token, bool allowed);
    event ActionPolicySet(uint8 indexed action, bool needsApproval, uint64 delay);
    event ProposalTtlSet(uint64 ttl);
    event OperatorSet(
        address indexed operator,
        bytes16 indexed pqFingerprint,
        uint16 scopes,
        uint64 expiresAt,
        uint64 windowSeconds,
        uint32 maxCallsPerWindow,
        uint256 maxAmountPerWindow
    );
    event OperatorSuspended(address indexed operator, bytes16 indexed pqFingerprint, address indexed by);
    event PqIdentityRevoked(bytes16 indexed pqFingerprint, address indexed operator, address indexed by);
    event GatewayPaused(address indexed by);
    event GatewayUnpaused(address indexed by);

    event IntentProposed(
        bytes32 indexed intentId,
        address indexed operator,
        bytes16 indexed pqFingerprint,
        address token,
        uint8 action,
        bytes32 pqAttestation,
        uint64 expiresAt
    );
    event IntentApproved(
        bytes32 indexed intentId,
        address indexed guardian,
        bytes16 indexed pqFingerprint,
        bytes32 pqApprovalAttestation,
        uint8 approvals
    );
    event IntentVetoed(
        bytes32 indexed intentId,
        address indexed guardian,
        bytes16 indexed pqFingerprint,
        bytes32 pqVetoAttestation
    );
    event AgentActionExecuted(
        bytes32 indexed intentId,
        address indexed operator,
        bytes16 indexed pqFingerprint,
        address token,
        uint8 action,
        address from,
        address to,
        uint256 amount,
        address onchainId,
        bytes32 pqAttestation
    );

    // ----------------------------------------------------------------- errors

    error NotGovernance();
    error NotGuardian();
    error Reentrancy();
    error GatewayIsPaused();
    error BadSignature();
    error UnknownOperator();
    error OperatorInactive();
    error OperatorExpired();
    error PqIdentityIsRevoked();
    error ActionNotInScope(uint8 action);
    error TokenNotAllowed(address token);
    error IntentExpired();
    error BadNonce(uint64 expected, uint64 got);
    error MissingPqAttestation();
    error BadShape(uint8 action);
    error UnknownAction(uint8 action);
    error CallBudgetExceeded();
    error AmountBudgetExceeded();
    error InvalidConfig();
    error FingerprintInUse(address operator);
    error ProposalNotPending();
    error ProposalExists(bytes32 intentId);
    error AlreadyApproved();
    error SelfApproval();
    error NotApprovedYet();
    error DelayNotElapsed();
    error ProposalExpired();
    error GuardianPqNotBound();
    error PqApprovalRequired();
    error ApprovalExpired();
    error InvalidDecision(uint8 decision);
    error TokenCallFailed();

    // -------------------------------------------------------------- modifiers

    modifier onlyGovernance() {
        if (msg.sender != governance) revert NotGovernance();
        _;
    }

    modifier onlyGuardian() {
        if (!isGuardian[msg.sender]) revert NotGuardian();
        _;
    }

    modifier nonReentrant() {
        if (_lock != 1) revert Reentrancy();
        _lock = 2;
        _;
        _lock = 1;
    }

    // ------------------------------------------------------------ constructor

    constructor(address governance_, address[] memory guardians, uint8 threshold) {
        if (governance_ == address(0)) revert InvalidConfig();
        governance = governance_;
        emit GovernanceTransferred(address(0), governance_);
        for (uint256 i = 0; i < guardians.length; i++) _setGuardian(guardians[i], true);
        _setThreshold(threshold);
        for (uint8 a = 0; a < ACTION_COUNT; a++) {
            bool containment = a == uint8(Action.FreezeAddress) || a == uint8(Action.FreezePartial)
                || a == uint8(Action.Pause);
            uint64 delay = _isValue(a) ? 1 hours : 0;
            _policy[a] = ActionPolicy({needsApproval: !containment, delay: delay});
            emit ActionPolicySet(a, !containment, delay);
        }
    }

    // ------------------------------------------------------------- governance

    function transferGovernance(address next) external onlyGovernance {
        pendingGovernance = next;
        emit GovernanceTransferStarted(governance, next);
    }

    function acceptGovernance() external {
        if (msg.sender != pendingGovernance || msg.sender == address(0)) revert NotGovernance();
        emit GovernanceTransferred(governance, msg.sender);
        governance = msg.sender;
        pendingGovernance = address(0);
    }

    function setGuardian(address guardian, bool enabled) external onlyGovernance {
        _setGuardian(guardian, enabled);
        if (approvalThreshold > guardianCount) revert InvalidConfig();
    }

    /// @notice Bind or clear a guardian's 16-byte KEYflower PQ fingerprint.
    /// Mirror of operator binding: one PQ identity cannot belong to both an
    /// operator and a guardian, and revoked fingerprints can never be bound.
    function setGuardianPqIdentity(address guardian, bytes16 pqFingerprint) external onlyGovernance {
        if (!isGuardian[guardian]) revert NotGuardian();
        bytes16 oldFp = guardianPqFingerprint[guardian];
        if (pqFingerprint != bytes16(0)) {
            if (pqRevoked[pqFingerprint]) revert PqIdentityIsRevoked();
            address boundG = guardianOfFingerprint[pqFingerprint];
            if (boundG != address(0) && boundG != guardian) revert FingerprintInUse(boundG);
            address boundOp = operatorOfFingerprint[pqFingerprint];
            if (boundOp != address(0)) revert FingerprintInUse(boundOp);
        }
        if (oldFp != bytes16(0) && oldFp != pqFingerprint) {
            delete guardianOfFingerprint[oldFp];
        }
        guardianPqFingerprint[guardian] = pqFingerprint;
        if (pqFingerprint != bytes16(0)) guardianOfFingerprint[pqFingerprint] = guardian;
        emit GuardianPqIdentitySet(guardian, pqFingerprint);
    }

    /// @notice Require guardians to commit a PQ-signed approval attestation
    /// (`approveWithPq` / `approveBySig`) before proposals can execute.
    function setRequirePqApprovals(bool required) external onlyGovernance {
        requirePqApprovals = required;
        emit RequirePqApprovalsSet(required);
    }

    function setApprovalThreshold(uint8 threshold) external onlyGovernance {
        _setThreshold(threshold);
    }

    function setTokenAllowed(address token, bool allowed) external onlyGovernance {
        if (token == address(0)) revert InvalidConfig();
        tokenAllowed[token] = allowed;
        emit TokenAllowed(token, allowed);
    }

    function setProposalTtl(uint64 ttl) external onlyGovernance {
        if (ttl < 1 hours || ttl > 30 days) revert InvalidConfig();
        proposalTtl = ttl;
        emit ProposalTtlSet(ttl);
    }

    /// @notice Value actions can never be made immediate (hard floor).
    function setActionPolicy(uint8 action, bool needsApproval, uint64 delay) external onlyGovernance {
        if (action >= ACTION_COUNT) revert UnknownAction(action);
        if (_isValue(action) && !needsApproval) revert InvalidConfig();
        if (delay > 30 days) revert InvalidConfig();
        _policy[action] = ActionPolicy({needsApproval: needsApproval, delay: delay});
        emit ActionPolicySet(action, needsApproval, delay);
    }

    /// @notice Register or reconfigure an operator (its EVM key + KEYflower fingerprint).
    /// Resets nothing but the scope/limits; nonces and windows carry over.
    function setOperator(
        address operator,
        bytes16 pqFingerprint,
        uint16 scopes,
        uint64 expiresAt,
        uint64 windowSeconds,
        uint32 maxCallsPerWindow,
        uint256 maxAmountPerWindow
    ) external onlyGovernance {
        if (operator == address(0) || pqFingerprint == bytes16(0) || isGuardian[operator]) revert InvalidConfig();
        if (scopes == 0 || scopes >= (uint16(1) << ACTION_COUNT)) revert InvalidConfig();
        if (windowSeconds == 0 || maxCallsPerWindow == 0) revert InvalidConfig();
        if (pqRevoked[pqFingerprint]) revert PqIdentityIsRevoked();
        address bound = operatorOfFingerprint[pqFingerprint];
        if (bound != address(0) && bound != operator) revert FingerprintInUse(bound);
        address boundG = guardianOfFingerprint[pqFingerprint];
        if (boundG != address(0)) revert FingerprintInUse(boundG);
        Operator storage o = _operators[operator];
        if (o.pqFingerprint != bytes16(0) && o.pqFingerprint != pqFingerprint) {
            delete operatorOfFingerprint[o.pqFingerprint];
        }
        o.active = true;
        o.pqFingerprint = pqFingerprint;
        o.scopes = scopes;
        o.expiresAt = expiresAt;
        o.windowSeconds = windowSeconds;
        o.maxCallsPerWindow = maxCallsPerWindow;
        o.maxAmountPerWindow = maxAmountPerWindow;
        operatorOfFingerprint[pqFingerprint] = operator;
        emit OperatorSet(operator, pqFingerprint, scopes, expiresAt, windowSeconds, maxCallsPerWindow, maxAmountPerWindow);
    }

    function unpauseGateway() external onlyGovernance {
        gatewayPaused = false;
        emit GatewayUnpaused(msg.sender);
    }

    // ------------------------------------------------------- guardian (stop)

    function suspendOperator(address operator) external onlyGuardian {
        Operator storage o = _operators[operator];
        if (o.pqFingerprint == bytes16(0)) revert UnknownOperator();
        o.active = false;
        emit OperatorSuspended(operator, o.pqFingerprint, msg.sender);
    }

    /// @notice Mirror of a KEYflower "compromised" CRL entry: permanent, can't be re-bound.
    function revokePqIdentity(bytes16 pqFingerprint) external onlyGuardian {
        if (pqFingerprint == bytes16(0)) revert InvalidConfig();
        pqRevoked[pqFingerprint] = true;
        address operator = operatorOfFingerprint[pqFingerprint];
        if (operator != address(0)) _operators[operator].active = false;
        address subject = operator != address(0) ? operator : guardianOfFingerprint[pqFingerprint];
        emit PqIdentityRevoked(pqFingerprint, subject, msg.sender);
    }

    function pauseGateway() external onlyGuardian {
        gatewayPaused = true;
        emit GatewayPaused(msg.sender);
    }

    function veto(bytes32 intentId) external onlyGuardian {
        _veto(intentId, msg.sender, bytes32(0), bytes16(0));
    }

    /// @notice Veto a pending proposal and commit the guardian's ML-DSA-87 veto document hash.
    function vetoWithPq(bytes32 intentId, bytes32 pqVetoAttestation) external onlyGuardian {
        if (pqVetoAttestation == bytes32(0)) revert MissingPqAttestation();
        bytes16 gFp = _requireActiveGuardianPq(msg.sender);
        _veto(intentId, msg.sender, pqVetoAttestation, gFp);
    }

    function approve(bytes32 intentId) external onlyGuardian {
        if (requirePqApprovals) revert PqApprovalRequired();
        bytes16 gFp = guardianPqFingerprint[msg.sender];
        if (gFp != bytes16(0) && pqRevoked[gFp]) revert PqIdentityIsRevoked();
        _approve(intentId, msg.sender, bytes32(0), bytes16(0));
    }

    /// @notice Approve a pending proposal and commit the guardian's ML-DSA-87 approval document hash.
    function approveWithPq(bytes32 intentId, bytes32 pqApprovalAttestation) external onlyGuardian {
        if (pqApprovalAttestation == bytes32(0)) revert MissingPqAttestation();
        bytes16 gFp = _requireActiveGuardianPq(msg.sender);
        _approve(intentId, msg.sender, pqApprovalAttestation, gFp);
    }

    /// @notice Relay an EIP-712 guardian approval or veto. Supports both EOA
    /// guardians (65-byte ECDSA) and smart-contract guardians such as Safe
    /// multisigs (ERC-1271 `isValidSignature`). When `pqApprovalAttestation` is
    /// zero, classical mode applies (refused for Approve if `requirePqApprovals`
    /// is enabled; emergency Veto remains unconditional).
    function approveBySig(GuardianApproval calldata ap, bytes calldata sig) external nonReentrant {
        if (ap.decision > uint8(GuardianDecision.Veto)) revert InvalidDecision(ap.decision);
        if (block.timestamp > ap.deadline) revert ApprovalExpired();
        if (!isGuardian[ap.guardian]) revert NotGuardian();
        bytes16 gFp;
        if (ap.pqApprovalAttestation != bytes32(0)) {
            gFp = _requireActiveGuardianPq(ap.guardian);
        } else if (ap.decision == uint8(GuardianDecision.Approve)) {
            if (requirePqApprovals) revert PqApprovalRequired();
            bytes16 bound = guardianPqFingerprint[ap.guardian];
            if (bound != bytes16(0) && pqRevoked[bound]) revert PqIdentityIsRevoked();
        }
        if (!_isValidGuardianSignature(ap.guardian, approvalDigest(ap), sig)) revert BadSignature();
        if (ap.decision == uint8(GuardianDecision.Approve)) {
            _approve(ap.intentId, ap.guardian, ap.pqApprovalAttestation, gFp);
        } else {
            _veto(ap.intentId, ap.guardian, ap.pqApprovalAttestation, gFp);
        }
    }

    // ---------------------------------------------------------- operator path

    /// @notice Submit a signed intent. Anyone may relay it; the signer is recovered.
    /// Containment actions execute now; others become proposals for guardians.
    function submit(AgentIntent calldata it, bytes calldata sig) external nonReentrant returns (bytes32 intentId) {
        if (gatewayPaused) revert GatewayIsPaused();
        intentId = intentDigest(it);
        address operator = _recover(intentId, sig);
        Operator storage o = _operators[operator];
        _checkOperator(o);
        if (it.action >= ACTION_COUNT) revert UnknownAction(it.action);
        if (o.scopes & (uint16(1) << it.action) == 0) revert ActionNotInScope(it.action);
        if (!tokenAllowed[it.token]) revert TokenNotAllowed(it.token);
        if (block.timestamp > it.deadline) revert IntentExpired();
        if (it.nonce != o.nonce) revert BadNonce(o.nonce, it.nonce);
        if (it.pqAttestation == bytes32(0)) revert MissingPqAttestation();
        _checkShape(it);
        o.nonce += 1;
        _consumeBudget(o, it.amount);

        if (_policy[it.action].needsApproval) {
            Proposal storage p = _proposals[intentId];
            // Write-once: the id is the EIP-712 digest, which does not name the
            // signer, so another operator signing the same struct at the same
            // nonce must not reset an existing (even executed or vetoed)
            // proposal to Pending and inherit its guardian approvals.
            if (p.status != Status.None) revert ProposalExists(intentId);
            uint64 expiresAt = uint64(block.timestamp) + proposalTtl;
            p.intent = it;
            p.operator = operator;
            p.pqFingerprint = o.pqFingerprint;
            p.createdAt = uint64(block.timestamp);
            p.expiresAt = expiresAt;
            p.status = Status.Pending;
            emit IntentProposed(intentId, operator, o.pqFingerprint, it.token, it.action, it.pqAttestation, expiresAt);
        } else {
            _execute(intentId, operator, o.pqFingerprint, it);
        }
    }

    /// @notice Execute an approved proposal once its delay has passed. Anyone may call.
    function executeApproved(bytes32 intentId) external nonReentrant {
        if (gatewayPaused) revert GatewayIsPaused();
        Proposal storage p = _proposals[intentId];
        if (p.status != Status.Pending) revert ProposalNotPending();
        if (block.timestamp > p.expiresAt) revert ProposalExpired();
        if (requirePqApprovals && p.pqApprovals < approvalThreshold) revert PqApprovalRequired();
        uint8 effectiveCount = requirePqApprovals ? p.pqApprovals : p.approvals;
        uint64 effectiveApprovedAt = p.approvedAt != 0 ? p.approvedAt : thresholdLoweredAt;
        if (effectiveCount < approvalThreshold || effectiveApprovedAt == 0 || effectiveApprovedAt < p.createdAt) {
            revert NotApprovedYet();
        }
        if (block.timestamp < uint256(effectiveApprovedAt) + _policy[p.intent.action].delay) revert DelayNotElapsed();
        Operator storage o = _operators[p.operator];
        _checkOperator(o); // suspension/revocation after proposing still blocks execution
        if (o.pqFingerprint != p.pqFingerprint) revert PqIdentityIsRevoked();
        if (!tokenAllowed[p.intent.token]) revert TokenNotAllowed(p.intent.token);
        if (p.approvedAt == 0) p.approvedAt = effectiveApprovedAt;
        p.status = Status.Executed;
        AgentIntent memory it = p.intent;
        _execute(intentId, p.operator, p.pqFingerprint, it);
    }

    // ------------------------------------------------------------------ views

    function domainSeparator() public view returns (bytes32) {
        return keccak256(abi.encode(DOMAIN_TYPEHASH, NAME_HASH, VERSION_HASH, block.chainid, address(this)));
    }

    function intentDigest(AgentIntent calldata it) public view returns (bytes32) {
        bytes32 structHash = keccak256(
            abi.encode(
                INTENT_TYPEHASH,
                it.token,
                it.action,
                it.from,
                it.to,
                it.amount,
                it.onchainId,
                it.pqAttestation,
                it.nonce,
                it.deadline
            )
        );
        return keccak256(abi.encodePacked("\x19\x01", domainSeparator(), structHash));
    }

    function approvalDigest(GuardianApproval calldata ap) public view returns (bytes32) {
        bytes32 structHash = keccak256(
            abi.encode(APPROVAL_TYPEHASH, ap.guardian, ap.intentId, ap.decision, ap.pqApprovalAttestation, ap.deadline)
        );
        return keccak256(abi.encodePacked("\x19\x01", domainSeparator(), structHash));
    }

    function getOperator(address operator) external view returns (Operator memory) {
        return _operators[operator];
    }

    function getProposal(bytes32 intentId) external view returns (Proposal memory) {
        return _proposals[intentId];
    }

    function actionPolicy(uint8 action) external view returns (ActionPolicy memory) {
        if (action >= ACTION_COUNT) revert UnknownAction(action);
        return _policy[action];
    }

    // --------------------------------------------------------------- internal

    function _isValue(uint8 action) private pure returns (bool) {
        return VALUE_ACTIONS & (uint16(1) << action) != 0;
    }

    function _setGuardian(address guardian, bool enabled) private {
        if (guardian == address(0)) revert InvalidConfig();
        if (enabled && _operators[guardian].pqFingerprint != bytes16(0)) revert InvalidConfig();
        if (isGuardian[guardian] == enabled) return;
        isGuardian[guardian] = enabled;
        if (enabled) guardianCount += 1;
        else {
            guardianCount -= 1;
            bytes16 oldFp = guardianPqFingerprint[guardian];
            if (oldFp != bytes16(0)) {
                delete guardianOfFingerprint[oldFp];
                delete guardianPqFingerprint[guardian];
                emit GuardianPqIdentitySet(guardian, bytes16(0));
            }
        }
        emit GuardianSet(guardian, enabled);
    }

    function _requireActiveGuardianPq(address guardian) private view returns (bytes16 gFp) {
        gFp = guardianPqFingerprint[guardian];
        if (gFp == bytes16(0)) revert GuardianPqNotBound();
        if (pqRevoked[gFp]) revert PqIdentityIsRevoked();
    }

    function _approve(bytes32 intentId, address guardian, bytes32 pqAttestation, bytes16 gFp) private {
        Proposal storage p = _proposals[intentId];
        if (p.status != Status.Pending) revert ProposalNotPending();
        if (block.timestamp > p.expiresAt) revert ProposalExpired();
        if (guardian == p.operator || (gFp != bytes16(0) && gFp == p.pqFingerprint)) revert SelfApproval();
        if (hasApproved[intentId][guardian]) revert AlreadyApproved();
        hasApproved[intentId][guardian] = true;
        p.approvals += 1;
        if (pqAttestation != bytes32(0)) {
            p.pqApprovals += 1;
            approvalPqAttestation[intentId][guardian] = pqAttestation;
            approvalPqFingerprint[intentId][guardian] = gFp;
        }
        // The delay runs from when the CURRENT threshold was met: if governance
        // raised it mid-flight, or switched to requirePqApprovals, the approval
        // that meets the new bar restarts it.
        uint8 effectiveCount = requirePqApprovals ? p.pqApprovals : p.approvals;
        if (effectiveCount >= approvalThreshold && (p.approvedAt == 0 || effectiveCount == approvalThreshold)) {
            p.approvedAt = uint64(block.timestamp);
        }
        emit IntentApproved(intentId, guardian, gFp, pqAttestation, p.approvals);
    }

    function _veto(bytes32 intentId, address guardian, bytes32 pqAttestation, bytes16 gFp) private {
        Proposal storage p = _proposals[intentId];
        if (p.status != Status.Pending) revert ProposalNotPending();
        p.status = Status.Vetoed;
        if (pqAttestation != bytes32(0)) {
            vetoPqAttestation[intentId] = pqAttestation;
            vetoPqFingerprint[intentId] = gFp;
        }
        emit IntentVetoed(intentId, guardian, gFp, pqAttestation);
    }

    function _setThreshold(uint8 threshold) private {
        if (threshold == 0 || threshold > guardianCount) revert InvalidConfig();
        if (threshold < approvalThreshold) thresholdLoweredAt = uint64(block.timestamp);
        approvalThreshold = threshold;
        emit ApprovalThresholdSet(threshold);
    }

    function _checkOperator(Operator storage o) private view {
        if (o.pqFingerprint == bytes16(0)) revert UnknownOperator();
        if (pqRevoked[o.pqFingerprint]) revert PqIdentityIsRevoked();
        if (!o.active) revert OperatorInactive();
        if (o.expiresAt != 0 && block.timestamp > o.expiresAt) revert OperatorExpired();
    }

    function _checkShape(AgentIntent calldata it) private pure {
        // need bits: from, to, amount, onchainId (1 = required non-zero, 0 = must be zero)
        uint8 a = it.action;
        uint8 need;
        if (a == uint8(Action.FreezeAddress) || a == uint8(Action.UnfreezeAddress)) need = 0x1;
        else if (a == uint8(Action.FreezePartial) || a == uint8(Action.UnfreezePartial)) need = 0x5;
        else if (a == uint8(Action.Pause) || a == uint8(Action.Unpause)) need = 0x0;
        else if (a == uint8(Action.ForcedTransfer)) need = 0x7;
        else if (a == uint8(Action.Mint)) need = 0x6;
        else if (a == uint8(Action.Burn)) need = 0x5;
        else need = 0xB; // Recover: from, to, onchainId
        bool okFrom = (it.from != address(0)) == (need & 0x1 != 0);
        bool okTo = (it.to != address(0)) == (need & 0x2 != 0);
        bool okAmount = (it.amount != 0) == (need & 0x4 != 0);
        bool okId = (it.onchainId != address(0)) == (need & 0x8 != 0);
        bool distinct = it.from == address(0) || it.from != it.to;
        if (!(okFrom && okTo && okAmount && okId && distinct)) revert BadShape(a);
    }

    function _consumeBudget(Operator storage o, uint256 amount) private {
        if (block.timestamp >= uint256(o.windowStart) + o.windowSeconds) {
            o.windowStart = uint64(block.timestamp);
            o.windowCalls = 0;
            o.windowAmount = 0;
        }
        if (o.windowCalls + 1 > o.maxCallsPerWindow) revert CallBudgetExceeded();
        if (o.windowAmount + amount > o.maxAmountPerWindow) revert AmountBudgetExceeded();
        o.windowCalls += 1;
        o.windowAmount += amount;
    }

    function _execute(bytes32 intentId, address operator, bytes16 fp, AgentIntent memory it) private {
        IERC3643Agentable t = IERC3643Agentable(it.token);
        Action a = Action(it.action);
        if (a == Action.FreezeAddress) t.setAddressFrozen(it.from, true);
        else if (a == Action.UnfreezeAddress) t.setAddressFrozen(it.from, false);
        else if (a == Action.FreezePartial) t.freezePartialTokens(it.from, it.amount);
        else if (a == Action.UnfreezePartial) t.unfreezePartialTokens(it.from, it.amount);
        else if (a == Action.Pause) t.pause();
        else if (a == Action.Unpause) t.unpause();
        else if (a == Action.ForcedTransfer) {
            if (!t.forcedTransfer(it.from, it.to, it.amount)) revert TokenCallFailed();
        } else if (a == Action.Mint) t.mint(it.to, it.amount);
        else if (a == Action.Burn) t.burn(it.from, it.amount);
        else if (!t.recoveryAddress(it.from, it.to, it.onchainId)) revert TokenCallFailed();
        emit AgentActionExecuted(
            intentId, operator, fp, it.token, it.action, it.from, it.to, it.amount, it.onchainId, it.pqAttestation
        );
    }

    function _isValidGuardianSignature(address signer, bytes32 digest, bytes calldata sig) private view returns (bool) {
        if (signer.code.length == 0) {
            return _tryRecover(digest, sig) == signer;
        }
        return _isValidERC1271(signer, digest, sig);
    }

    /// @dev Bounded-returndata ERC-1271 staticcall: immune to state mutation
    /// (STATICCALL), return-bombs (copies at most 32 bytes), short returns,
    /// dirty trailing bits, and reverting verifiers (e.g. Safe checkSignatures).
    function _isValidERC1271(address signer, bytes32 digest, bytes calldata sig) private view returns (bool ok) {
        bytes memory payload = abi.encodeCall(IERC1271.isValidSignature, (digest, sig));
        bytes32 expected = bytes32(ERC1271_MAGIC);
        assembly {
            let success := staticcall(gas(), signer, add(payload, 0x20), mload(payload), 0x00, 0x20)
            if and(success, iszero(lt(returndatasize(), 0x20))) {
                ok := eq(mload(0x00), expected)
            }
        }
    }

    function _tryRecover(bytes32 digest, bytes calldata sig) private pure returns (address) {
        if (sig.length != 65) return address(0);
        bytes32 r = bytes32(sig[0:32]);
        bytes32 s = bytes32(sig[32:64]);
        uint8 v = uint8(sig[64]);
        if (v < 27) v += 27;
        if ((v != 27 && v != 28) || uint256(s) > HALF_N) return address(0);
        return ecrecover(digest, v, r, s);
    }

    function _recover(bytes32 digest, bytes calldata sig) private pure returns (address signer) {
        signer = _tryRecover(digest, sig);
        if (signer == address(0)) revert BadSignature();
    }
}
