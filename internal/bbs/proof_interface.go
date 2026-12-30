package bbs

import (
	"errors"
	"fmt"
)

// ProofGen creates a BBS proof with selective disclosure. See BBS spec section 3.5.3
func (i *Implementation) ProofGen(pkBytes []byte, signature []byte, header []byte, ph []byte, messages [][]byte, disclosedIndexes []int) ([]byte, error) {
	if header == nil {
		header = []byte{}
	}
	if ph == nil {
		ph = []byte{}
	}
	if messages == nil {
		messages = [][]byte{}
	}
	if disclosedIndexes == nil {
		disclosedIndexes = []int{}
	}

	// Validate input lengths
	if len(pkBytes) != i.ciphersuite.OctetPointLength()*2 {
		return nil, errors.New("INVALID: public key length")
	}
	if len(signature) != i.ciphersuite.OctetPointLength()+i.ciphersuite.OctetScalarLength() {
		return nil, errors.New("INVALID: signature length")
	}

	apiID := i.apiID

	// Step 1: message_scalars = messages_to_scalars(messages, api_id)
	messageScalars, err := i.MessagesToScalars(messages, apiID)
	if err != nil {
		return nil, fmt.Errorf("failed to convert messages to scalars: %w", err)
	}

	// Step 2: generators = create_generators(length(messages) + 1, api_id)
	generators, err := i.CreateGenerators(uint64(len(messages))+1, apiID)
	if err != nil {
		return nil, err
	}

	// Step 3: proof = CoreProofGen(PK, signature, generators, header, ph, message_scalars, disclosed_indexes, api_id)
	proof, err := i.CoreProofGen(pkBytes, signature, generators, header, ph, messageScalars, disclosedIndexes, apiID)
	if err != nil {
		return nil, err
	}

	return proof, nil
}

// ProofVerify validates a BBS proof. See BBS spec section 3.5.4
func (i *Implementation) ProofVerify(pkBytes []byte, proof []byte, header []byte, ph []byte, disclosedMessages [][]byte, disclosedIndexes []int) (bool, error) {
	if header == nil {
		header = []byte{}
	}
	if ph == nil {
		ph = []byte{}
	}
	if disclosedMessages == nil {
		disclosedMessages = [][]byte{}
	}
	if disclosedIndexes == nil {
		disclosedIndexes = []int{}
	}

	apiID := i.apiID

	proofLenFloor := 3*i.ciphersuite.OctetPointLength() + 4*i.ciphersuite.OctetScalarLength()
	if len(proof) < proofLenFloor {
		return false, errors.New("INVALID: proof too short")
	}
	U := (len(proof) - proofLenFloor) / i.ciphersuite.OctetScalarLength()
	R := len(disclosedIndexes)

	messageScalars, err := i.MessagesToScalars(disclosedMessages, apiID)
	if err != nil {
		return false, fmt.Errorf("failed to convert messages to scalars: %w", err)
	}

	// Step 2: generators = create_generators(U + R + 1, api_id)
	generators, err := i.CreateGenerators(uint64(U+R+1), apiID)
	if err != nil {
		return false, err
	}

	// Step 3: result = CoreProofVerify(PK, proof, generators, header, ph, message_scalars, disclosed_indexes, api_id)
	valid, err := i.CoreProofVerify(pkBytes, proof, generators, header, ph, messageScalars, disclosedIndexes, apiID)
	if err != nil {
		return false, err
	}

	return valid, nil
}
