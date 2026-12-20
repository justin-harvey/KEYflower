// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @title MockBadMlDsaVerifier
/// @notice Adversarial ML-DSA-87 verifier test fixture exercising every
/// bounded-STATICCALL defense in KeyflowerAgentGateway._verifyOnChainMlDsa:
///   0 = reverts
///   1 = short returndata (32 bytes instead of 96)
///   2 = return-bomb (65,536 bytes starting with valid words)
///   3 = non-canonical bool word (2 instead of 1)
///   4 = dirty trailing bits in bytes16 fp word
///   5 = attempts SSTORE state mutation (must fail under STATICCALL)
///   6 = matching bytes16 fingerprint but wrong bytes32 pqKeyHashTail
///   7 = empty returndata (mimics EOA / unactivated precompile)
contract MockBadMlDsaVerifier {
    uint8 public mode;
    bytes16 public spoofFp;
    bytes32 public spoofTail;
    uint256 public touched;

    constructor(uint8 mode_, bytes16 spoofFp_, bytes32 spoofTail_) {
        mode = mode_;
        spoofFp = spoofFp_;
        spoofTail = spoofTail_;
    }

    fallback() external {
        uint8 m = mode;
        bytes16 fp = spoofFp;
        bytes32 tail = spoofTail;
        if (m == 0) {
            revert("boom");
        }
        if (m == 1) {
            assembly {
                mstore(0x00, 1)
                return(0x00, 0x20)
            }
        }
        if (m == 2) {
            // Return-bomb: 64 KiB payload whose first 96 bytes look valid.
            assembly {
                let ptr := mload(0x40)
                mstore(ptr, 1)
                mstore(add(ptr, 0x20), fp)
                mstore(add(ptr, 0x40), tail)
                return(ptr, 0x10000)
            }
        }
        if (m == 3) {
            assembly {
                mstore(0x00, 2)
                mstore(0x20, fp)
                mstore(0x40, tail)
                return(0x00, 0x60)
            }
        }
        if (m == 4) {
            // Non-zero low bits in bytes16 word.
            uint256 dirtyFp = uint256(bytes32(fp)) | 1;
            assembly {
                mstore(0x00, 1)
                mstore(0x20, dirtyFp)
                mstore(0x40, tail)
                return(0x00, 0x60)
            }
        }
        if (m == 5) {
            touched = 1;
            assembly {
                mstore(0x00, 1)
                mstore(0x20, fp)
                mstore(0x40, tail)
                return(0x00, 0x60)
            }
        }
        if (m == 6) {
            // Matching 128-bit fp, tampered 256-bit SHA-384 tail.
            bytes32 badTail = bytes32(uint256(tail) ^ 1);
            assembly {
                mstore(0x00, 1)
                mstore(0x20, fp)
                mstore(0x40, badTail)
                return(0x00, 0x60)
            }
        }
        // mode 7: empty return
        assembly {
            return(0x00, 0x00)
        }
    }
}
