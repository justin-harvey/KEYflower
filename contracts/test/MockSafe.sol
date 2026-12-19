// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {IERC1271} from "../src/interfaces/IERC1271.sol";

/// @title Test-only Safe v1.3/v1.4 ERC-1271 multisig fixture
/// @notice Reproduces Gnosis Safe's CompatibilityFallbackHandler ERC-1271
/// semantics (SafeMessage EIP-712 wrapping, threshold distinct ECDSA owner
/// signatures sorted by ascending address, v=1 approvedHashes, and empty-sig
/// signedMessages for SignMessageLib) plus direct execution and owner rotation.
/// NOT a production Safe contract.
contract MockSafe is IERC1271 {
    bytes4 private constant MAGIC = 0x1626ba7e;
    bytes32 private constant DOMAIN_SEPARATOR_TYPEHASH =
        keccak256("EIP712Domain(uint256 chainId,address verifyingContract)");
    bytes32 private constant SAFE_MSG_TYPEHASH = keccak256("SafeMessage(bytes message)");
    uint256 private constant HALF_N = 0x7fffffffffffffffffffffffffffffff5d576e7357a4501ddfe92f46681b20a0;

    mapping(address => bool) public isOwner;
    uint256 public ownerCount;
    uint256 public threshold;
    mapping(bytes32 => uint256) public signedMessages;
    mapping(address => mapping(bytes32 => uint256)) public approvedHashes;

    constructor(address[] memory owners, uint256 threshold_) {
        require(threshold_ > 0 && threshold_ <= owners.length, "bad threshold");
        for (uint256 i = 0; i < owners.length; i++) {
            address o = owners[i];
            require(o != address(0) && !isOwner[o], "bad owner");
            isOwner[o] = true;
        }
        ownerCount = owners.length;
        threshold = threshold_;
    }

    function domainSeparator() public view returns (bytes32) {
        return keccak256(abi.encode(DOMAIN_SEPARATOR_TYPEHASH, block.chainid, address(this)));
    }

    function getMessageHash(bytes memory message) public view returns (bytes32) {
        bytes32 safeMessageHash = keccak256(abi.encode(SAFE_MSG_TYPEHASH, keccak256(message)));
        return keccak256(abi.encodePacked(bytes1(0x19), bytes1(0x01), domainSeparator(), safeMessageHash));
    }

    /// @notice Simulate Safe SignMessageLib: marks `abi.encode(dataHash)` as signed on-chain.
    function signMessageHash(bytes32 dataHash) external {
        require(isOwner[msg.sender], "not owner");
        bytes32 msgHash = getMessageHash(abi.encode(dataHash));
        signedMessages[msgHash] = 1;
    }

    /// @notice Simulate Safe approveHash for a single owner (used with v=1 signature).
    function approveHash(bytes32 msgHash) external {
        require(isOwner[msg.sender], "not owner");
        approvedHashes[msg.sender][msgHash] = 1;
    }

    /// @notice Rotate Safe owners / threshold in tests.
    function removeOwner(address owner, uint256 newThreshold) external {
        require(isOwner[msg.sender], "not owner");
        require(isOwner[owner], "unknown owner");
        require(newThreshold > 0 && newThreshold <= ownerCount - 1, "bad threshold");
        isOwner[owner] = false;
        ownerCount -= 1;
        threshold = newThreshold;
    }

    function addOwner(address owner, uint256 newThreshold) external {
        require(isOwner[msg.sender], "not owner");
        require(owner != address(0) && !isOwner[owner], "bad owner");
        require(newThreshold > 0 && newThreshold <= ownerCount + 1, "bad threshold");
        isOwner[owner] = true;
        ownerCount += 1;
        threshold = newThreshold;
    }

    function setThreshold(uint256 newThreshold) external {
        require(isOwner[msg.sender], "not owner");
        require(newThreshold > 0 && newThreshold <= ownerCount, "bad threshold");
        threshold = newThreshold;
    }

    /// @notice Direct Safe execution helper for testing msg.sender == Safe calls.
    function exec(address to, bytes calldata data) external returns (bytes memory ret) {
        require(isOwner[msg.sender], "not owner");
        (bool ok, bytes memory r) = to.call(data);
        if (!ok) {
            assembly {
                revert(add(r, 0x20), mload(r))
            }
        }
        return r;
    }

    /// @notice Matches Safe v1.3/v1.4 CompatibilityFallbackHandler.isValidSignature.
    function isValidSignature(bytes32 _dataHash, bytes calldata _signature) external view override returns (bytes4) {
        bytes32 msgHash = getMessageHash(abi.encode(_dataHash));
        if (_signature.length == 0) {
            require(signedMessages[msgHash] != 0, "Hash not approved");
            return MAGIC;
        }
        checkNSignatures(msgHash, _signature, threshold);
        return MAGIC;
    }

    function checkNSignatures(bytes32 dataHash, bytes calldata signatures, uint256 required) public view {
        require(required > 0, "GS001");
        require(signatures.length >= required * 65, "GS020");
        address lastOwner = address(0);
        for (uint256 i = 0; i < required; i++) {
            uint256 off = i * 65;
            bytes32 r = bytes32(signatures[off:off + 32]);
            bytes32 s = bytes32(signatures[off + 32:off + 64]);
            uint8 v = uint8(signatures[off + 64]);
            address currentOwner;
            if (v == 1) {
                currentOwner = address(uint160(uint256(r)));
                require(approvedHashes[currentOwner][dataHash] != 0, "GS025");
            } else {
                require((v == 27 || v == 28) && uint256(s) <= HALF_N, "GS026");
                currentOwner = ecrecover(dataHash, v, r, s);
            }
            require(currentOwner > lastOwner && isOwner[currentOwner], "GS026");
            lastOwner = currentOwner;
        }
    }
}

/// @title Test-only adversarial ERC-1271 contract for edge-case verification
/// @notice Modes:
///   0 = valid magic (0x1626ba7e)
///   1 = invalid magic (0xffffffff)
///   2 = dirty trailing bits (0x1626ba7e0000...0001)
///   3 = short/empty returndata (0 bytes)
///   4 = always reverts
///   5 = return-bomb (65536 bytes starting with 0x1626ba7e)
///   6 = attempts state write inside fallback (fails under STATICCALL)
contract MockBadERC1271 {
    uint8 public mode;
    uint256 public counter;

    function setMode(uint8 m) external {
        mode = m;
    }

    fallback() external {
        uint8 m = mode;
        if (m == 0) {
            assembly {
                mstore(0x00, shl(224, 0x1626ba7e))
                return(0x00, 0x20)
            }
        } else if (m == 1) {
            assembly {
                mstore(0x00, shl(224, 0xffffffff))
                return(0x00, 0x20)
            }
        } else if (m == 2) {
            assembly {
                mstore(0x00, or(shl(224, 0x1626ba7e), 1))
                return(0x00, 0x20)
            }
        } else if (m == 3) {
            assembly {
                return(0x00, 0x00)
            }
        } else if (m == 4) {
            revert("boom");
        } else if (m == 5) {
            // Return 65536 bytes whose first word is valid magic (tests bounded 32-byte copy).
            assembly {
                let ptr := mload(0x40)
                mstore(ptr, shl(224, 0x1626ba7e))
                return(ptr, 0x10000)
            }
        } else {
            // Mode 6: attempt state mutation (must fail because gateway uses STATICCALL).
            counter += 1;
            assembly {
                mstore(0x00, shl(224, 0x1626ba7e))
                return(0x00, 0x20)
            }
        }
    }
}
