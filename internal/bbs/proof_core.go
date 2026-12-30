package bbs

import (
	"errors"

	bls12381 "github.com/consensys/gnark-crypto/ecc/bls12-381"
	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
)

// CoreProofGen computes a zero-knowledge proof-of-knowledge of a signature. See BBS spec section 3.6.3
func (i *Implementation) CoreProofGen(pkBytes []byte, signature []byte, generators []bls12381.G1Affine, header []byte, ph []byte, messages []fr.Element, disclosedIndexes []int, apiID []byte) ([]byte, error) {
	if header == nil {
		header = []byte{}
	}
	if ph == nil {
		ph = []byte{}
	}
	if messages == nil {
		messages = []fr.Element{}
	}
	if disclosedIndexes == nil {
		disclosedIndexes = []int{}
	}
	if apiID == nil {
		apiID = []byte{}
	}

	A, e, err := i.OctetsToSignature(signature)
	if err != nil {
		return nil, err
	}

	initRes, err := i.ProofInit(pkBytes, []any{A, e}, generators, header, messages, disclosedIndexes, apiID)
	if err != nil {
		return nil, err
	}

	if err := ValidateInitRes(initRes); err != nil {
		return nil, err
	}

	challenge, err := i.ProofChallengeCalculate(initRes, ph, apiID)
	if err != nil {
		return nil, err
	}

	proof, err := i.ProofFinalize(initRes, challenge)
	if err != nil {
		return nil, err
	}

	return proof, nil
}

// CoreProofVerify performs the core proof verification. See BBS spec section 3.6.4
func (i *Implementation) CoreProofVerify(pkBytes []byte, proof []byte, generators []bls12381.G1Affine, header []byte, ph []byte, disclosedMessages []fr.Element, disclosedIndexes []int, apiID []byte) (bool, error) {
	if header == nil {
		header = []byte{}
	}
	if ph == nil {
		ph = []byte{}
	}
	if disclosedMessages == nil {
		disclosedMessages = []fr.Element{}
	}
	if disclosedIndexes == nil {
		disclosedIndexes = []int{}
	}
	if apiID == nil {
		apiID = []byte{}
	}

	proofResult, err := i.OctetsToProof(proof)
	if err != nil {
		return false, err
	}

	W, err := i.OctetsToPublicKey(pkBytes)
	if err != nil {
		return false, err
	}

	initRes, err := i.ProofVerifyInit(pkBytes, proofResult, generators, header, disclosedMessages, disclosedIndexes, apiID)
	if err != nil {
		return false, err
	}

	challenge, err := i.ProofChallengeCalculate(initRes, ph, apiID)
	if err != nil {
		return false, err
	}

	proofChallenge, ok := proofResult[len(proofResult)-1].(fr.Element)
	if !ok {
		return false, errors.New("INVALID: proof challenge format")
	}

	if !challenge.Equal(&proofChallenge) {
		return false, nil // Invalid proof, but not an error
	}
	Abar, ok := proofResult[0].(bls12381.G1Affine)
	if !ok {
		return false, errors.New("INVALID: proof Abar format")
	}
	Bbar, ok := proofResult[1].(bls12381.G1Affine)
	if !ok {
		return false, errors.New("INVALID: proof Bbar format")
	}

	// This checks e(Abar, W) = e(Bbar, BP2) where BP2 = -P2
	valid, err := i.verifyPairing(Abar, W, Bbar)
	if err != nil {
		return false, err
	}
	if !valid {
		return false, nil // Invalid proof, but not an error
	}

	return true, nil
}

// verifyPairing checks the pairing equation: e(Abar, W) = e(Bbar, BP2)
// where BP2 = -P2 (the negative of the G2 generator)
func (i *Implementation) verifyPairing(Abar bls12381.G1Affine, W bls12381.G2Affine, Bbar bls12381.G1Affine) (bool, error) {
	// Calculate -P2
	BP2 := i.ciphersuite.BP2()
	var negP2 bls12381.G2Affine
	negP2.Neg(&BP2)

	pairing, err := i.ciphersuite.Pair([]bls12381.G1Affine{Abar, Bbar}, []bls12381.G2Affine{W, negP2})
	if err != nil {
		return false, err
	}

	var identity bls12381.GT
	identity.SetOne()
	return pairing.Equal(&identity), nil
}
