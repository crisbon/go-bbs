package bbs

import (
	bls12381 "github.com/consensys/gnark-crypto/ecc/bls12-381"
	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
)

func (i *Implementation) MultiExponentiationG1(points []bls12381.G1Affine, scalars []fr.Element) (bls12381.G1Affine, error) {
	return i.ciphersuite.MultiExponentiationG1(points, scalars)
}
