// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @title ERC-1271 Standard Signature Validation Method for Contracts
/// @notice Minimal interface used by KeyflowerAgentGateway to authenticate
/// smart-contract guardians such as Safe multisigs.
interface IERC1271 {
    /// @notice Returns `0x1626ba7e` (the selector of this function) when
    /// `signature` is valid for `hash` according to the contract's rules.
    function isValidSignature(bytes32 hash, bytes calldata signature) external view returns (bytes4 magicValue);
}
