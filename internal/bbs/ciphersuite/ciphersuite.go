package ciphersuite

import (
	bls12381 "github.com/consensys/gnark-crypto/ecc/bls12-381"
	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
)

// Ciphersuite contains the ciphersuite parameters and cryptographic operations
// required by the BBS scheme. The current BBS draft defines two ciphersuites
// over BLS12-381, so the group and scalar types remain concrete here.
type Ciphersuite interface {
	ID() []byte
	OctetScalarLength() int
	OctetPointLength() int
	ExpandLength() int

	ExpandMessage(msg, dst []byte, length int) []byte
	HashToG1(msg, dst []byte) (bls12381.G1Affine, error)

	P1() bls12381.G1Affine
	BP2() bls12381.G2Affine

	PointToOctetsG1(bls12381.G1Affine) []byte
	PointToOctetsG2(bls12381.G2Affine) []byte
	OctetsToPointG1([]byte) (bls12381.G1Affine, error)
	OctetsToPointG2([]byte) (bls12381.G2Affine, error)

	MultiExponentiationG1([]bls12381.G1Affine, []fr.Element) (bls12381.G1Affine, error)
	Pair([]bls12381.G1Affine, []bls12381.G2Affine) (bls12381.GT, error)
	RandomBytes(int) ([]byte, error)
}
