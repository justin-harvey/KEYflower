// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @notice The agent-only surface of an ERC-3643 (T-REX) permissioned token.
/// Signatures match T-REX IToken, so a deployed T-REX token works unchanged once
/// the token owner calls `addAgent(gateway)`.
interface IERC3643Agentable {
    function setAddressFrozen(address userAddress, bool freeze) external;
    function freezePartialTokens(address userAddress, uint256 amount) external;
    function unfreezePartialTokens(address userAddress, uint256 amount) external;
    function pause() external;
    function unpause() external;
    function forcedTransfer(address from, address to, uint256 amount) external returns (bool);
    function mint(address to, uint256 amount) external;
    function burn(address userAddress, uint256 amount) external;
    function recoveryAddress(address lostWallet, address newWallet, address investorOnchainID) external returns (bool);
}
