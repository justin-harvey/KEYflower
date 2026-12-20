package mldsa87

import (
	"bytes"
	"crypto/sha512"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"

	"github.com/ava-labs/subnet-evm/precompile/contract"
	"github.com/ava-labs/subnet-evm/vmerrs"
	"github.com/cloudflare/circl/sign/mldsa/mldsa87"
	"github.com/ethereum/go-ethereum/accounts/abi"
	"github.com/ethereum/go-ethereum/common"
)

const (
	// FIPS 204 ML-DSA-87 (NIST Category 5) exact byte sizes.
	RawPublicKeySize  = mldsa87.PublicKeySize // 2,592 bytes
	SpkiPrefixSize    = 22                    // ASN.1 SPKI DER header for OID 2.16.840.1.101.3.4.3.19
	SpkiPublicKeySize = SpkiPrefixSize + RawPublicKeySize // 2,614 bytes
	SignatureSize     = mldsa87.SignatureSize // 4,627 bytes
	MaxMessageSize    = 65536                 // 64 KiB DoS ceiling

	// Gas schedule (Avalanche Subnet-EVM custom precompile).
	VerifyBaseGasCost    uint64 = 25000
	VerifyPerWordGasCost uint64 = 50
	DigestGasCost        uint64 = 3000
)

// Canonical ASN.1 SPKI DER prefix for id-ml-dsa-87 (OID 2.16.840.1.101.3.4.3.19):
//   30 82 0a 32              SEQUENCE (2610 bytes)
//   30 0b                    SEQUENCE (11 bytes)
//   06 09 60 86 48 01 65 03 04 03 13   OID 2.16.840.1.101.3.4.3.19
//   03 82 0a 21 00           BIT STRING (2593 bytes: 0 unused bits + 2592 B pk)
var spkiPrefix = mustDecodeHex("30820a32300b060960864801650304031303820a2100")

const abiJSON = `[
  {
    "name": "verify",
    "type": "function",
    "stateMutability": "view",
    "inputs": [
      { "name": "publicKey", "type": "bytes" },
      { "name": "message", "type": "bytes" },
      { "name": "signature", "type": "bytes" }
    ],
    "outputs": [
      { "name": "valid", "type": "bool" }
    ]
  },
  {
    "name": "verifyKeyflower",
    "type": "function",
    "stateMutability": "view",
    "inputs": [
      { "name": "spkiPublicKey", "type": "bytes" },
      { "name": "message", "type": "bytes" },
      { "name": "signature", "type": "bytes" }
    ],
    "outputs": [
      { "name": "valid", "type": "bool" },
      { "name": "pqFingerprint", "type": "bytes16" },
      { "name": "pqKeyHashTail", "type": "bytes32" }
    ]
  },
  {
    "name": "keyflowerDigest",
    "type": "function",
    "stateMutability": "view",
    "inputs": [
      { "name": "spkiPublicKey", "type": "bytes" }
    ],
    "outputs": [
      { "name": "valid", "type": "bool" },
      { "name": "pqFingerprint", "type": "bytes16" },
      { "name": "pqKeyHashTail", "type": "bytes32" }
    ]
  }
]`

var (
	MlDsa87ABI                = mustParseABI(abiJSON)
	MlDsa87VerifierPrecompile = createPrecompile()
	errMessageTooLarge        = errors.New("mldsa87: message exceeds 65536 bytes")
)

func mustDecodeHex(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}

func mustParseABI(raw string) abi.ABI {
	parsed, err := abi.JSON(strings.NewReader(raw))
	if err != nil {
		panic(err)
	}
	return parsed
}

func verifyGas(msgLen int) uint64 {
	words := uint64((msgLen + 31) / 32)
	return VerifyBaseGasCost + words*VerifyPerWordGasCost
}

// extractRawPublicKey accepts either a raw 2,592-byte FIPS 204 ML-DSA-87
// public key or a canonical 2,614-byte ASN.1 SPKI DER public key.
func extractRawPublicKey(pub []byte) ([]byte, bool) {
	if len(pub) == RawPublicKeySize {
		return pub, true
	}
	if len(pub) == SpkiPublicKeySize && bytes.Equal(pub[:SpkiPrefixSize], spkiPrefix) {
		return pub[SpkiPrefixSize:], true
	}
	return nil, false
}

// verifyPureMlDsa87 performs pure FIPS 204 ML-DSA-87 verification (ctx = "").
func verifyPureMlDsa87(rawPub, msg, sig []byte) bool {
	if len(rawPub) != RawPublicKeySize || len(sig) != SignatureSize {
		return false
	}
	var pk mldsa87.PublicKey
	if err := pk.UnmarshalBinary(rawPub); err != nil {
		return false
	}
	return mldsa87.Verify(&pk, msg, nil, sig)
}

// computeKeyflowerDigest validates a canonical 2,614-byte ML-DSA-87 SPKI DER
// key and returns SHA-384(spki) split as (bytes16 fp, bytes32 tail).
func computeKeyflowerDigest(spki []byte) (valid bool, fp [16]byte, tail [32]byte) {
	if len(spki) != SpkiPublicKeySize || !bytes.Equal(spki[:SpkiPrefixSize], spkiPrefix) {
		return false, fp, tail
	}
	sum := sha512.Sum384(spki)
	copy(fp[:], sum[:16])
	copy(tail[:], sum[16:48])
	return true, fp, tail
}

func runVerify(
	_ contract.AccessibleState,
	_ common.Address,
	_ common.Address,
	input []byte,
	suppliedGas uint64,
	_ bool,
) ([]byte, uint64, error) {
	if suppliedGas < VerifyBaseGasCost {
		return nil, 0, vmerrs.ErrOutOfGas
	}
	method := MlDsa87ABI.Methods["verify"]
	unpacked, err := method.Inputs.Unpack(input)
	if err != nil || len(unpacked) != 3 {
		return nil, suppliedGas - VerifyBaseGasCost, fmt.Errorf("invalid verify input: %w", err)
	}
	pub := unpacked[0].([]byte)
	msg := unpacked[1].([]byte)
	sig := unpacked[2].([]byte)
	if len(msg) > MaxMessageSize {
		return nil, suppliedGas - VerifyBaseGasCost, errMessageTooLarge
	}
	gasCost := verifyGas(len(msg))
	if suppliedGas < gasCost {
		return nil, 0, vmerrs.ErrOutOfGas
	}
	remaining := suppliedGas - gasCost
	rawPub, ok := extractRawPublicKey(pub)
	valid := ok && verifyPureMlDsa87(rawPub, msg, sig)
	out, err := method.Outputs.Pack(valid)
	if err != nil {
		return nil, remaining, err
	}
	return out, remaining, nil
}

func runVerifyKeyflower(
	_ contract.AccessibleState,
	_ common.Address,
	_ common.Address,
	input []byte,
	suppliedGas uint64,
	_ bool,
) ([]byte, uint64, error) {
	if suppliedGas < VerifyBaseGasCost {
		return nil, 0, vmerrs.ErrOutOfGas
	}
	method := MlDsa87ABI.Methods["verifyKeyflower"]
	unpacked, err := method.Inputs.Unpack(input)
	if err != nil || len(unpacked) != 3 {
		return nil, suppliedGas - VerifyBaseGasCost, fmt.Errorf("invalid verifyKeyflower input: %w", err)
	}
	spki := unpacked[0].([]byte)
	msg := unpacked[1].([]byte)
	sig := unpacked[2].([]byte)
	if len(msg) > MaxMessageSize {
		return nil, suppliedGas - VerifyBaseGasCost, errMessageTooLarge
	}
	gasCost := verifyGas(len(msg))
	if suppliedGas < gasCost {
		return nil, 0, vmerrs.ErrOutOfGas
	}
	remaining := suppliedGas - gasCost
	var zeroFp [16]byte
	var zeroTail [32]byte
	spkiOk, fp, tail := computeKeyflowerDigest(spki)
	if !spkiOk || !verifyPureMlDsa87(spki[SpkiPrefixSize:], msg, sig) {
		out, err := method.Outputs.Pack(false, zeroFp, zeroTail)
		return out, remaining, err
	}
	out, err := method.Outputs.Pack(true, fp, tail)
	return out, remaining, err
}

func runKeyflowerDigest(
	_ contract.AccessibleState,
	_ common.Address,
	_ common.Address,
	input []byte,
	suppliedGas uint64,
	_ bool,
) ([]byte, uint64, error) {
	if suppliedGas < DigestGasCost {
		return nil, 0, vmerrs.ErrOutOfGas
	}
	remaining := suppliedGas - DigestGasCost
	method := MlDsa87ABI.Methods["keyflowerDigest"]
	unpacked, err := method.Inputs.Unpack(input)
	if err != nil || len(unpacked) != 1 {
		return nil, remaining, fmt.Errorf("invalid keyflowerDigest input: %w", err)
	}
	spki := unpacked[0].([]byte)
	valid, fp, tail := computeKeyflowerDigest(spki)
	out, err := method.Outputs.Pack(valid, fp, tail)
	return out, remaining, err
}

func createPrecompile() contract.StatefulPrecompiledContract {
	fns := []*contract.StatefulPrecompileFunction{
		contract.NewStatefulPrecompileFunction(MlDsa87ABI.Methods["verify"].ID, runVerify),
		contract.NewStatefulPrecompileFunction(MlDsa87ABI.Methods["verifyKeyflower"].ID, runVerifyKeyflower),
		contract.NewStatefulPrecompileFunction(MlDsa87ABI.Methods["keyflowerDigest"].ID, runKeyflowerDigest),
	}
	precompile, err := contract.NewStatefulPrecompileContract(nil, fns)
	if err != nil {
		panic(err)
	}
	return precompile
}
