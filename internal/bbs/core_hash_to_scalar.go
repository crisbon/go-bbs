package bbs

import (
	"errors"

	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
)

// ================================================================
// Scalar representation utilities

// ExpandMessageXOF is retained as a compatibility wrapper for the default
// interface and delegates expansion to the configured ciphersuite.
func (i *Implementation) ExpandMessageXOF(msg []byte, dst []byte, lenInBytes int) []byte {
	return i.ciphersuite.ExpandMessage(msg, dst, lenInBytes)
}

// mapToScalarAsHash implements map_to_scalar_as_hash from Section 4.3.1.1
//
// Inputs:
// - msg, an octet string.
// - dst, an octet string representing the domain separation tag.
//
// Outputs:
// - scalar, a scalar.
//
// Procedure:
// 1. uniform_bytes = expand_message(msg, dst, expand_len)
// 2. scalar = OS2IP(uniform_bytes) mod r
// 3. if scalar == 0, return INVALID
// 4. return scalar
func (i *Implementation) mapToScalarAsHash(msg []byte, dst []byte) (fr.Element, error) {
	var scalar fr.Element

	// 1. uniform_bytes = expand_message(msg, dst, expand_len)
	uniformBytes := i.ciphersuite.ExpandMessage(msg, dst, i.ciphersuite.ExpandLength())

	// 2. scalar = OS2IP(uniform_bytes) mod r
	// SetBytes interprets uniformBytes as big-endian integer and reduces mod r
	scalar.SetBytes(uniformBytes)

	// 3. if scalar == 0, return INVALID
	if scalar.IsZero() {
		return scalar, errors.New("INVALID: scalar is zero")
	}

	// 4. return scalar
	return scalar, nil
}

// HashToScalar implements hash_to_scalar using map_to_scalar_as_hash
// as specified in Section 6.2.1 (map_to_scalar: map_to_scalar_as_hash)
func (i *Implementation) HashToScalar(msg []byte, dst []byte) (fr.Element, error) {
	if dst == nil {
		dst = append(append([]byte{}, i.ciphersuite.ID()...), []byte(i.h2SID)...)
	}
	return i.mapToScalarAsHash(msg, dst)
}
