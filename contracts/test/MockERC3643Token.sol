// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @notice TEST FIXTURE ONLY. A minimal ERC-3643-style permissioned token with
/// T-REX agent semantics (freeze, partial freeze, pause, forced transfer that
/// unfreezes as needed, mint/burn, wallet recovery). `verified` stands in for
/// the Identity Registry's `isVerified`. Not a compliant T-REX implementation.
contract MockERC3643Token {
    address public owner;
    mapping(address => bool) public isAgent;
    mapping(address => bool) public verified;
    mapping(address => uint256) public balanceOf;
    mapping(address => bool) public isFrozen;
    mapping(address => uint256) public getFrozenTokens;
    uint256 public totalSupply;
    bool public paused;

    event Transfer(address indexed from, address indexed to, uint256 amount);
    event RecoverySuccess(address indexed lostWallet, address indexed newWallet, address indexed onchainId);

    modifier onlyOwner() {
        require(msg.sender == owner, "not owner");
        _;
    }

    modifier onlyAgent() {
        require(isAgent[msg.sender], "AgentRole: caller does not have the Agent role");
        _;
    }

    constructor() {
        owner = msg.sender;
    }

    function addAgent(address a) external onlyOwner {
        isAgent[a] = true;
    }

    function removeAgent(address a) external onlyOwner {
        isAgent[a] = false;
    }

    function setVerified(address a, bool v) external onlyOwner {
        verified[a] = v;
    }

    function transfer(address to, uint256 amount) external returns (bool) {
        require(!paused, "Pausable: paused");
        require(!isFrozen[msg.sender] && !isFrozen[to], "wallet is frozen");
        require(verified[to], "Transfer not possible");
        require(balanceOf[msg.sender] - getFrozenTokens[msg.sender] >= amount, "Insufficient Balance");
        balanceOf[msg.sender] -= amount;
        balanceOf[to] += amount;
        emit Transfer(msg.sender, to, amount);
        return true;
    }

    function setAddressFrozen(address user, bool freeze) external onlyAgent {
        isFrozen[user] = freeze;
    }

    function freezePartialTokens(address user, uint256 amount) external onlyAgent {
        require(balanceOf[user] >= getFrozenTokens[user] + amount, "Amount exceeds available balance");
        getFrozenTokens[user] += amount;
    }

    function unfreezePartialTokens(address user, uint256 amount) external onlyAgent {
        require(getFrozenTokens[user] >= amount, "Amount should be less than or equal to frozen tokens");
        getFrozenTokens[user] -= amount;
    }

    function pause() external onlyAgent {
        paused = true;
    }

    function unpause() external onlyAgent {
        paused = false;
    }

    function forcedTransfer(address from, address to, uint256 amount) external onlyAgent returns (bool) {
        require(balanceOf[from] >= amount, "sender balance too low");
        require(verified[to], "Transfer not possible");
        uint256 free = balanceOf[from] - getFrozenTokens[from];
        if (amount > free) getFrozenTokens[from] -= amount - free;
        balanceOf[from] -= amount;
        balanceOf[to] += amount;
        emit Transfer(from, to, amount);
        return true;
    }

    function mint(address to, uint256 amount) external onlyAgent {
        require(verified[to], "Identity is not verified.");
        balanceOf[to] += amount;
        totalSupply += amount;
        emit Transfer(address(0), to, amount);
    }

    function burn(address user, uint256 amount) external onlyAgent {
        require(balanceOf[user] >= amount, "cannot burn more than balance");
        uint256 free = balanceOf[user] - getFrozenTokens[user];
        if (amount > free) getFrozenTokens[user] -= amount - free;
        balanceOf[user] -= amount;
        totalSupply -= amount;
        emit Transfer(user, address(0), amount);
    }

    function recoveryAddress(address lost, address fresh, address onchainId) external onlyAgent returns (bool) {
        require(balanceOf[lost] != 0, "no tokens to recover");
        require(onchainId != address(0), "no identity");
        uint256 bal = balanceOf[lost];
        uint256 frozen = getFrozenTokens[lost];
        balanceOf[lost] = 0;
        getFrozenTokens[lost] = 0;
        balanceOf[fresh] += bal;
        getFrozenTokens[fresh] += frozen;
        if (isFrozen[lost]) isFrozen[fresh] = true;
        verified[fresh] = verified[lost];
        verified[lost] = false;
        emit Transfer(lost, fresh, bal);
        emit RecoverySuccess(lost, fresh, onchainId);
        return true;
    }
}
