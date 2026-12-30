// Package bbs provides the BBS signature and selective-disclosure proof
// application interface defined by draft-irtf-cfrg-bbs-signatures-15.
package bbs

import (
	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
	internalbbs "github.com/crisbon/go-bbs/internal/bbs"
)

// BBS exposes the BBS signature and selective-disclosure proof operations.
type BBS interface {
	KeyGen(keyMaterial []byte, keyInfo []byte, keyDst []byte) (fr.Element, error)
	SkToPk(sk fr.Element) ([]byte, error)
	Sign(sk fr.Element, pkBytes []byte, header []byte, messages [][]byte) ([]byte, error)
	Verify(pkBytes []byte, signature []byte, header []byte, messages [][]byte) (bool, error)
	ProofGen(pkBytes []byte, signature []byte, header []byte, ph []byte, messages [][]byte, disclosedIndexes []int) ([]byte, error)
	ProofVerify(pkBytes []byte, proof []byte, header []byte, ph []byte, disclosedMessages [][]byte, disclosedIndexes []int) (bool, error)
}

// NewBBS returns the default BLS12-381-SHAKE-256 implementation.
func NewBBS() BBS {
	return internalbbs.New()
}

var defaultImplementation = internalbbs.New()

// KeyGen derives a secret key from key material.
func KeyGen(keyMaterial []byte, keyInfo []byte, keyDst []byte) (fr.Element, error) {
	return defaultImplementation.KeyGen(keyMaterial, keyInfo, keyDst)
}

// SkToPk derives the serialized public key corresponding to sk.
func SkToPk(sk fr.Element) ([]byte, error) {
	return defaultImplementation.SkToPk(sk)
}

// Sign creates a BBS signature over messages and header.
func Sign(sk fr.Element, pkBytes []byte, header []byte, messages [][]byte) ([]byte, error) {
	return defaultImplementation.Sign(sk, pkBytes, header, messages)
}

// Verify verifies a BBS signature over messages and header.
func Verify(pkBytes []byte, signature []byte, header []byte, messages [][]byte) (bool, error) {
	return defaultImplementation.Verify(pkBytes, signature, header, messages)
}

// ProofGen creates a selective-disclosure proof for a BBS signature.
func ProofGen(pkBytes []byte, signature []byte, header []byte, ph []byte, messages [][]byte, disclosedIndexes []int) ([]byte, error) {
	return defaultImplementation.ProofGen(pkBytes, signature, header, ph, messages, disclosedIndexes)
}

// ProofVerify verifies a selective-disclosure BBS proof.
func ProofVerify(pkBytes []byte, proof []byte, header []byte, ph []byte, disclosedMessages [][]byte, disclosedIndexes []int) (bool, error) {
	return defaultImplementation.ProofVerify(pkBytes, proof, header, ph, disclosedMessages, disclosedIndexes)
}
