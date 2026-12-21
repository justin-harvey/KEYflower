// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

import {AccountERC7579} from "@openzeppelin/contracts/account/extensions/draft-AccountERC7579.sol";
import {SignerECDSA} from "@openzeppelin/contracts/utils/cryptography/signers/SignerECDSA.sol";
import {AbstractSigner} from "@openzeppelin/contracts/utils/cryptography/signers/AbstractSigner.sol";
import {IEntryPoint} from "@openzeppelin/contracts/interfaces/draft-IERC4337.sol";

/// Test-only ERC-7579 smart account: OpenZeppelin Contracts 5.4 `AccountERC7579`
/// (unmodified module manager, execution and UserOp routing) with an ECDSA owner
/// as the native signer, pointed at an ERC-4337 EntryPoint v0.7 instance.
///
/// Two thin test adaptations, both owner-side only:
///  * `entryPoint()` returns the locally deployed v0.7 EntryPoint (OZ defaults to v0.8);
///  * owner signatures validate natively (UserOps whose nonce key names no
///    installed validator, and ERC-1271 when no validator module claims the signature).
contract TestERC7579Account is AccountERC7579, SignerECDSA {
    IEntryPoint private immutable _ep;

    constructor(IEntryPoint ep, address owner) SignerECDSA(owner) {
        _ep = ep;
    }

    function entryPoint() public view override returns (IEntryPoint) {
        return _ep;
    }

    function isValidSignature(bytes32 hash, bytes calldata signature) public view override returns (bytes4) {
        bytes4 viaModule = super.isValidSignature(hash, signature);
        if (viaModule == this.isValidSignature.selector) return viaModule;
        return _rawSignatureValidation(hash, signature) ? this.isValidSignature.selector : bytes4(0xffffffff);
    }

    function _rawSignatureValidation(bytes32 hash, bytes calldata signature)
        internal
        view
        override(AccountERC7579, SignerECDSA)
        returns (bool)
    {
        return SignerECDSA._rawSignatureValidation(hash, signature);
    }
}
