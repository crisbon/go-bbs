package bbs

import (
	"errors"
	"fmt"
	"math"

	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
)

// MessagesToScalars maps a list of input messages as octet strings
// to their respective scalar values, required by Sign, Verify, ProofGen,
// and ProofVerify
func (i *Implementation) MessagesToScalars(messages [][]byte, apiID []byte) ([]fr.Element, error) {
	if apiID == nil {
		apiID = []byte{}
	}

	if len(messages) > math.MaxInt {
		return nil, errors.New("INVALID: too many messages")
	}

	dst := append(apiID, []byte(MAP_MSG_TO_SCALAR_AS_HASH_ID)...)
	scalars := make([]fr.Element, len(messages))

	for index, msg := range messages {
		msgCopy := append([]byte{}, msg...)
		scalar, err := i.HashToScalar(msgCopy, dst)
		if err != nil {
			return nil, fmt.Errorf("INVALID: hash_to_scalar failed for message %d: %w", index, err)
		}
		scalars[index] = scalar
	}

	return scalars, nil
}
