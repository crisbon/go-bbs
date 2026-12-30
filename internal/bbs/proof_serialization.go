package bbs

import (
	"bytes"
	"errors"
	"fmt"

	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
)

// ProofToOctets encodes a proof to an octet string. See BBS spec section 4.2.5.4
func (i *Implementation) ProofToOctets(proof []any) ([]byte, error) {
	if len(proof) < 7 {
		return nil, errors.New("INVALID: proof format")
	}

	// Extract components: (Abar, Bbar, D, e^, r1^, r3^, (m^_1, ..., m^_U), challenge)
	return i.Serialize(proof...)
}

// OctetsToProof deserializes a proof from octets. See BBS spec section 4.2.4.5
func (i *Implementation) OctetsToProof(proofOctets []byte) ([]interface{}, error) {
	// Minimum length: 3 points + 4 scalars
	minLen := 3*i.ciphersuite.OctetPointLength() + 4*i.ciphersuite.OctetScalarLength()
	if len(proofOctets) < minLen {
		return nil, errors.New("INVALID: proof octets too short")
	}

	// Calculate number of commitment scalars
	remainingLen := len(proofOctets) - minLen
	if remainingLen%i.ciphersuite.OctetScalarLength() != 0 {
		return nil, errors.New("INVALID: proof octets length")
	}
	U := remainingLen / i.ciphersuite.OctetScalarLength()

	proof := make([]interface{}, 0, 7+U)
	offset := 0

	// Extract 3 G1 points: Abar, Bbar, D
	for j := 0; j < 3; j++ {
		pointBytes := proofOctets[offset : offset+i.ciphersuite.OctetPointLength()]
		point, err := i.OctetsToPointG1(pointBytes)
		if err != nil {
			return nil, fmt.Errorf("INVALID: failed to deserialize point %d: %w", j, err)
		}
		if point.IsInfinity() {
			return nil, fmt.Errorf("INVALID: proof point %d is identity", j)
		}
		if !point.IsInSubGroup() {
			return nil, fmt.Errorf("INVALID: proof point %d not in correct subgroup", j)
		}
		proof = append(proof, point)
		offset += i.ciphersuite.OctetPointLength()
	}

	// Extract 3 + U scalars: e^, r1^, r3^, commitments..., challenge
	totalScalars := 3 + U + 1 // e^, r1^, r3^, commitments, challenge
	for scalarIndex := 0; scalarIndex < totalScalars; scalarIndex++ {
		scalarBytes := proofOctets[offset : offset+i.ciphersuite.OctetScalarLength()]
		var scalar fr.Element
		scalar.SetBytes(scalarBytes)
		scalarCanonicalBytes := scalar.Bytes()
		if scalar.IsZero() || !bytes.Equal(scalarBytes, scalarCanonicalBytes[:]) {
			return nil, fmt.Errorf("INVALID: proof scalar %d is zero or out of range", scalarIndex)
		}
		proof = append(proof, scalar)
		offset += i.ciphersuite.OctetScalarLength()
	}

	return proof, nil
}
