package bbs

import (
	"errors"

	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
)

// calculateRandomScalars generates the requested number of pseudo-random scalars. See BBS spec section 4.2.1
func (i *Implementation) calculateRandomScalars(count int) ([]fr.Element, error) {
	if count < 0 {
		return nil, errors.New("INVALID: negative count")
	}
	if count == 0 {
		return []fr.Element{}, nil
	}

	scalars := make([]fr.Element, count)
	for j := range count {
		scalar, err := i.randomScalar()
		if err != nil {
			return nil, err
		}
		scalars[j] = scalar
	}

	return scalars, nil
}
