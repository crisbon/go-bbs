package bbs

import (
	"crypto/rand"
	"fmt"
	"math/big"

	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
)

// ================================================================
// PRNG utilities

func (i *Implementation) randomScalar() (fr.Element, error) {
	var s fr.Element

	b := make([]byte, i.expandLen)
	_, err := rand.Read(b)
	if err != nil {
		return s, fmt.Errorf("failed to generate random bytes: %w", err)
	}

	bigInt := new(big.Int).SetBytes(b)

	// Reduce modulo the field order r to ensure result is in valid range
	modulus := fr.Modulus()
	bigInt.Mod(bigInt, modulus)

	s.SetBigInt(bigInt)

	return s, nil
}
