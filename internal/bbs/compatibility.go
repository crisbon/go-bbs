package bbs

import (
	bls12381 "github.com/consensys/gnark-crypto/ecc/bls12-381"
	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
)

// Compatibility adapters for callers of the pre-Implementation package API.
func KeyGen(keyMaterial, keyInfo, keyDst []byte) (fr.Element, error) {
	return New().KeyGen(keyMaterial, keyInfo, keyDst)
}
func SkToPk(sk fr.Element) ([]byte, error) { return New().SkToPk(sk) }
func Sign(sk fr.Element, pk, header []byte, messages [][]byte) ([]byte, error) {
	return New().Sign(sk, pk, header, messages)
}
func Verify(pk, signature, header []byte, messages [][]byte) (bool, error) {
	return New().Verify(pk, signature, header, messages)
}
func ProofGen(pk, signature, header, ph []byte, messages [][]byte, disclosedIndexes []int) ([]byte, error) {
	return New().ProofGen(pk, signature, header, ph, messages, disclosedIndexes)
}
func ProofVerify(pk, proof, header, ph []byte, disclosedMessages [][]byte, disclosedIndexes []int) (bool, error) {
	return New().ProofVerify(pk, proof, header, ph, disclosedMessages, disclosedIndexes)
}
func CreateP1() (bls12381.G1Affine, error) { return New().CreateP1() }
func GetP1() bls12381.G1Affine             { return New().GetP1() }
func CreateGenerators(count uint64, apiID []byte) ([]bls12381.G1Affine, error) {
	return New().CreateGenerators(count, apiID)
}
func MessagesToScalars(messages [][]byte, apiID []byte) ([]fr.Element, error) {
	return New().MessagesToScalars(messages, apiID)
}
func CalculateDomain(pk []byte, generators []bls12381.G1Affine, header, apiID []byte) (fr.Element, error) {
	return New().CalculateDomain(pk, generators, header, apiID)
}
func MultiExponentiationG1(points []bls12381.G1Affine, scalars []fr.Element) (bls12381.G1Affine, error) {
	return New().MultiExponentiationG1(points, scalars)
}
func ExpandMessageXOF(msg, dst []byte, length int) []byte {
	return New().ExpandMessageXOF(msg, dst, length)
}
func HashToScalarlar(msg, dst []byte) (fr.Element, error)     { return New().HashToScalar(msg, dst) }
func Serialize(input ...interface{}) ([]byte, error)          { return New().Serialize(input...) }
func PointToOctetsG1(p bls12381.G1Affine) []byte              { return New().PointToOctetsG1(p) }
func PointToOctetsG2(p bls12381.G2Affine) []byte              { return New().PointToOctetsG2(p) }
func OctetsToPointG1(input []byte) (bls12381.G1Affine, error) { return New().OctetsToPointG1(input) }
func OctetsToPointG2(input []byte) (bls12381.G2Affine, error) { return New().OctetsToPointG2(input) }
func OctetsToPublicKey(input []byte) (bls12381.G2Affine, error) {
	return New().OctetsToPublicKey(input)
}
func SignatureToOctets(a bls12381.G1Affine, e fr.Element) ([]byte, error) {
	return New().SignatureToOctets(a, e)
}
func OctetsToSignature(input []byte) (bls12381.G1Affine, fr.Element, error) {
	return New().OctetsToSignature(input)
}
func ProofToOctets(proof []any) ([]byte, error)         { return New().ProofToOctets(proof) }
func OctetsToProof(input []byte) ([]interface{}, error) { return New().OctetsToProof(input) }
func CoreProofGen(pk, signature []byte, generators []bls12381.G1Affine, header, ph []byte, messages []fr.Element, indexes []int, apiID []byte) ([]byte, error) {
	return New().CoreProofGen(pk, signature, generators, header, ph, messages, indexes, apiID)
}
func ProofInit(pk []byte, signature []any, generators []bls12381.G1Affine, header []byte, messages []fr.Element, indexes []int, apiID []byte) (*ProofInitRes, error) {
	return New().ProofInit(pk, signature, generators, header, messages, indexes, apiID)
}
