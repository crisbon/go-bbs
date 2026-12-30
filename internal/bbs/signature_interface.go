package bbs

import (
	"errors"
	"fmt"

	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
)

// Sign returns a BBS signature from a secret key. See BBS spec section 3.5.1
func (i *Implementation) Sign(sk fr.Element, pkBytes []byte, header []byte, messages [][]byte) ([]byte, error) {
	if header == nil {
		header = []byte{}
	}
	if messages == nil {
		messages = [][]byte{}
	}

	if sk.IsZero() {
		return nil, errors.New("INVALID: secret key cannot be zero")
	}
	if len(pkBytes) != i.ciphersuite.OctetPointLength()*2 {
		return nil, errors.New("INVALID: public key length")
	}

	apiID := i.apiID

	messageScalars, err := i.MessagesToScalars(messages, apiID)
	if err != nil {
		return nil, fmt.Errorf("failed to convert messages to scalars: %w", err)
	}

	generators, err := i.CreateGenerators(uint64(len(messages))+1, apiID)
	if err != nil {
		return nil, err
	}

	return i.CoreSign(sk, pkBytes, generators, header, messageScalars, apiID)
}

// Verify validates a BBS signature. See BBS spec section 3.5.2
func (i *Implementation) Verify(pkBytes []byte, signature []byte, header []byte, messages [][]byte) (bool, error) {
	if header == nil {
		header = []byte{}
	}
	if messages == nil {
		messages = [][]byte{}
	}

	if len(pkBytes) != i.ciphersuite.OctetPointLength()*2 {
		return false, errors.New("INVALID: public key length")
	}
	if len(signature) != i.ciphersuite.OctetPointLength()+i.ciphersuite.OctetScalarLength() {
		return false, errors.New("INVALID: signature length")
	}

	apiID := i.apiID

	messageScalars, err := i.MessagesToScalars(messages, apiID)
	if err != nil {
		return false, fmt.Errorf("failed to convert messages to scalars: %w", err)
	}

	generators, err := i.CreateGenerators(uint64(len(messages))+1, apiID)
	if err != nil {
		return false, err
	}

	return i.CoreVerify(pkBytes, signature, generators, header, messageScalars, apiID)
}
