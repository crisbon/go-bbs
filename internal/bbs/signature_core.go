package bbs

import (
	"errors"
	"math/big"

	bls12381 "github.com/consensys/gnark-crypto/ecc/bls12-381"
	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
)

// CoreSign computes a deterministic signature. See BBS spec section 3.6.1
func (i *Implementation) CoreSign(sk fr.Element, pkBytes []byte, generators []bls12381.G1Affine, header []byte, messages []fr.Element, apiID []byte) ([]byte, error) {
	if header == nil {
		header = []byte{}
	}
	if messages == nil {
		messages = []fr.Element{}
	}
	if apiID == nil {
		apiID = []byte{}
	}
	if sk.IsZero() {
		return nil, errors.New("INVALID: secret key cannot be zero")
	}
	if len(pkBytes) != i.ciphersuite.OctetPointLength()*2 {
		return nil, errors.New("INVALID: public key length")
	}

	L := len(messages)
	if len(generators) != L+1 {
		return nil, errors.New("INVALID: generators length")
	}

	// Step 1: domain = calculate_domain(PK, generators, header, api_id)
	domain, err := i.CalculateDomain(pkBytes, generators, header, apiID)
	if err != nil {
		return nil, err
	}

	// Step 2: e = hash_to_scalar(serialize((SK, msg_1, ..., msg_L, domain)), hash_to_scalar_dst)
	// Order is (SK, msg_1, ..., msg_L, domain)
	serializeInputs := []interface{}{sk}
	for _, m := range messages {
		serializeInputs = append(serializeInputs, m)
	}
	serializeInputs = append(serializeInputs, domain)

	ser, err := i.Serialize(serializeInputs...)
	if err != nil {
		return nil, err
	}

	// hash_to_scalar_dst = api_id || "H2S_"
	HashToScalarlarDST := append(append([]byte{}, i.apiID...), []byte(i.h2SID)...)
	e, err := i.HashToScalar(ser, HashToScalarlarDST)
	if err != nil {
		return nil, err
	}

	// Step 3: B = P1 + Q_1 * domain + H_1 * msg_1 + ... + H_L * msg_L
	var B bls12381.G1Jac
	P1 := i.ciphersuite.P1()
	B.FromAffine(&P1)

	// Q_1 * domain
	var tmpQ bls12381.G1Jac
	tmpQJac := bls12381.G1Jac{}
	tmpQJac.FromAffine(&generators[0])
	tmpQ.ScalarMultiplication(&tmpQJac, domain.BigInt(new(big.Int)))
	B.AddAssign(&tmpQ)

	// H_i * msg_i
	for i := 0; i < L; i++ {
		var tmpH bls12381.G1Jac
		tmpHJac := bls12381.G1Jac{}
		tmpHJac.FromAffine(&generators[i+1])
		tmpH.ScalarMultiplication(&tmpHJac, messages[i].BigInt(new(big.Int)))
		B.AddAssign(&tmpH)
	}

	// Step 4: A = B * (1 / (SK + e))
	// Check for the extremely rare case where (SK + e) = 0 mod r
	var denom fr.Element
	denom.Add(&sk, &e)
	if denom.IsZero() {
		return nil, errors.New("INVALID: SK + e = 0")
	}

	var denomInv fr.Element
	denomInv.Inverse(&denom)
	B.ScalarMultiplication(&B, denomInv.BigInt(new(big.Int)))

	A := bls12381.G1Affine{}
	A.FromJacobian(&B)

	if A.IsInfinity() {
		return nil, errors.New("INVALID: signature point is identity")
	}

	return i.SignatureToOctets(A, e)
}

// CoreVerify checks that a signature is valid. See BBS spec section 3.6.2
func (i *Implementation) CoreVerify(pkBytes []byte, signature []byte, generators []bls12381.G1Affine, header []byte, messages []fr.Element, apiID []byte) (bool, error) {
	if header == nil {
		header = []byte{}
	}
	if messages == nil {
		messages = []fr.Element{}
	}
	if apiID == nil {
		apiID = []byte{}
	}

	// Deserialization steps 1-3: signature_result = octets_to_signature(signature)
	A, e, err := i.OctetsToSignature(signature)
	if err != nil {
		return false, err // signature_result is INVALID
	}

	// Deserialization steps 4-5: W = octets_to_pubkey(PK)
	W, err := i.OctetsToPublicKey(pkBytes)
	if err != nil {
		return false, err // W is INVALID
	}

	// Deserialization steps 6-9
	L := len(messages)
	if len(generators) != L+1 {
		return false, errors.New("INVALID: generators length")
	}

	// Step 1: domain = calculate_domain(PK, generators, header, api_id)
	domain, err := i.CalculateDomain(pkBytes, generators, header, apiID)
	if err != nil {
		return false, err
	}

	// Step 2: B = multi_exponentiation_g1((P1, ...generators), (1, domain, ...messages))
	bPoints := make([]bls12381.G1Affine, 0, L+2)
	bPoints = append(bPoints, i.ciphersuite.P1())
	bPoints = append(bPoints, generators...)

	bScalars := make([]fr.Element, 0, L+2)
	var one fr.Element
	one.SetOne()
	bScalars = append(bScalars, one, domain)
	bScalars = append(bScalars, messages...)

	BAffine, err := i.ciphersuite.MultiExponentiationG1(bPoints, bScalars)
	if err != nil {
		return false, err
	}

	// Step 3: Pairing verification
	// The spec shows: if h(A, W) * h(A * e - B, BP2) != Identity_GT, return INVALID
	// But the standard BBS verification is: e(A, W + BP2 * e) * e(B, -BP2) = 1
	// We'll use the latter form which is mathematically equivalent and standard

	var BP2ScalarMult bls12381.G2Jac
	BP2 := i.ciphersuite.BP2()
	BP2Jac := bls12381.G2Jac{}
	BP2Jac.FromAffine(&BP2) // BP2 is the ciphersuite G2 generator
	BP2ScalarMult.ScalarMultiplication(&BP2Jac, e.BigInt(new(big.Int)))

	// Compute W + BP2 * e
	var WPlusBP2e bls12381.G2Jac
	WJac := bls12381.G2Jac{}
	WJac.FromAffine(&W)
	WPlusBP2e.Set(&WJac)
	WPlusBP2e.AddAssign(&BP2ScalarMult)

	var WPlusBP2eAffine bls12381.G2Affine
	WPlusBP2eAffine.FromJacobian(&WPlusBP2e)

	// Compute -BP2
	var negBP2 bls12381.G2Affine
	negBP2.Neg(&BP2)

	// Compute pairings: e(A, W + BP2 * e) * e(B, -BP2)
	pairing1, err := i.ciphersuite.Pair([]bls12381.G1Affine{A}, []bls12381.G2Affine{WPlusBP2eAffine})
	if err != nil {
		return false, err
	}

	pairing2, err := i.ciphersuite.Pair([]bls12381.G1Affine{BAffine}, []bls12381.G2Affine{negBP2})
	if err != nil {
		return false, err
	}

	// Multiply pairings
	result := pairing1
	result.Mul(&result, &pairing2)

	// Check if result equals identity in GT
	if result.IsOne() {
		return true, nil // VALID
	}

	return false, nil // INVALID
}
