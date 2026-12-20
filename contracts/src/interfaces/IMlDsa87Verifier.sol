// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @title IMlDsa87Verifier
/// @notice Avalanche L1 (Subnet-EVM) custom precompile interface for FIPS 204
/// ML-DSA-87 signature verification and KEYflower SPKI SHA-384 identity binding.
///
/// Canonical Avalanche L1 custom precompile address (Subnet-EVM user range
/// 0x0300...0000 - 0x03ff...ffff):
///   0x0300000000000000000000000000000000000087
///
/// Key & signature sizes (FIPS 204 ML-DSA-87 / NIST Category 5):
///   - Raw public key:       2,592 bytes
///   - SPKI DER public key:  2,614 bytes (22-byte OID 2.16.840.1.101.3.4.3.19
///                           header 30820a32300b060960864801650304031303820a2100
///                           followed by 2,592-byte raw public key)
///   - Signature:            4,627 bytes (pure ML-DSA-87, ctx = "")
///
/// Recommended gas schedule:
///   - verify / verifyKeyflower: 25,000 base + 50 per 32-byte message word
///   - keyflowerDigest:           3,000 base
///
/// Failure semantics:
///   - Invalid key/signature length, non-canonical SPKI header, or failed
///     signature verification returns `(false, ...)` without reverting.
///   - Malformed ABI calldata, message > 65,536 bytes, or insufficient gas
///     reverts / consumes all gas.
interface IMlDsa87Verifier {
    /// @notice Verify a pure FIPS 204 ML-DSA-87 (ctx = "") signature.
    /// @param publicKey Raw 2,592-byte ML-DSA-87 public key OR canonical
    ///        2,614-byte ASN.1 SPKI DER public key.
    /// @param message Arbitrary message bytes (<= 65,536 bytes).
    /// @param signature 4,627-byte FIPS 204 ML-DSA-87 signature.
    /// @return valid True iff the signature verifies under publicKey and message.
    function verify(bytes calldata publicKey, bytes calldata message, bytes calldata signature)
        external
        view
        returns (bool valid);

    /// @notice Verify a FIPS 204 ML-DSA-87 signature under a canonical KEYflower
    /// 2,614-byte SPKI DER public key and return its full 48-byte SHA-384 digest
    /// split as `(pqFingerprint, pqKeyHashTail)` = `(sha384[0..16], sha384[16..48])`.
    /// @dev Full 384-bit SHA-384 binding gives 2^192 quantum (Grover) second-preimage
    /// resistance, matching CNSA 2.0. Returns `(false, bytes16(0), bytes32(0))` on
    /// any invalid key, non-canonical SPKI header, or failed signature check.
    function verifyKeyflower(bytes calldata spkiPublicKey, bytes calldata message, bytes calldata signature)
        external
        view
        returns (bool valid, bytes16 pqFingerprint, bytes32 pqKeyHashTail);

    /// @notice Compute the KEYflower 48-byte SHA-384 identity digest of a
    /// canonical 2,614-byte ML-DSA-87 SPKI DER public key.
    /// @dev Returns `(false, bytes16(0), bytes32(0))` if the key is invalid SPKI DER.
    function keyflowerDigest(bytes calldata spkiPublicKey)
        external
        view
        returns (bool valid, bytes16 pqFingerprint, bytes32 pqKeyHashTail);
}
