// Package bbs provides the BBS signature and selective-disclosure proof
// application interface defined by draft-irtf-cfrg-bbs-signatures-15.
package bbs

import (
	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
	internalbbs "github.com/crisbon/go-bbs/internal/bbs"
	"github.com/crisbon/go-bbs/internal/bbs/ciphersuite"
	sha256suite "github.com/crisbon/go-bbs/internal/bbs/ciphersuite/bls12381_sha256"
	shake256suite "github.com/crisbon/go-bbs/internal/bbs/ciphersuite/bls12381_shake256"
)

// Ciphersuite defines the operations and parameters used by BBS.
type Ciphersuite = ciphersuite.Ciphersuite

var (
	// BLS12381SHAKE256 is the BLS12-381-SHAKE-256 ciphersuite.
	BLS12381SHAKE256 Ciphersuite = shake256suite.New()
	// BLS12381SHA256 is the BLS12-381-SHA-256 ciphersuite.
	BLS12381SHA256 Ciphersuite = sha256suite.New()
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

// NewBBS returns a BBS implementation using the supplied ciphersuite.
func NewBBS(suite Ciphersuite) BBS {
	return internalbbs.New(suite)
}
