package ciphersuite

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"

	"github.com/consensys/gnark-crypto/ecc"
	bls12381 "github.com/consensys/gnark-crypto/ecc/bls12-381"
	"github.com/consensys/gnark-crypto/ecc/bls12-381/fp"
	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
	"github.com/consensys/gnark-crypto/ecc/bls12-381/hash_to_curve"
)

// ExpandMessageFunc expands a message using a suite-specific hash function.
type ExpandMessageFunc func(msg, dst []byte, length int) []byte

// BLS12381 contains the operations and common parameters shared by the BLS12-381 BBS suites.
type BLS12381 struct {
	id             []byte
	octetScalarLen int
	octetPointLen  int
	expandLen      int
	p1             bls12381.G1Affine
	bp2            bls12381.G2Affine
	expandMessage  ExpandMessageFunc
}

var _ Ciphersuite = (*BLS12381)(nil)

// NewBLS12381 creates a BLS12-381 suite with the supplied identifier, P1 encoding, and expansion function.
func NewBLS12381(id, p1Hex string, expand ExpandMessageFunc) *BLS12381 {
	if expand == nil {
		panic("ciphersuite: nil expand_message function")
	}
	p1Bytes, err := hex.DecodeString(p1Hex)
	if err != nil {
		panic(err)
	}
	var p1 bls12381.G1Affine
	if _, err := p1.SetBytes(p1Bytes); err != nil {
		panic(err)
	}
	_, _, _, bp2 := bls12381.Generators()

	return &BLS12381{
		id:             []byte(id),
		octetScalarLen: 32,
		octetPointLen:  48,
		expandLen:      48,
		p1:             p1,
		bp2:            bp2,
		expandMessage:  expand,
	}
}

func (s *BLS12381) ID() []byte             { return append([]byte(nil), s.id...) }
func (s *BLS12381) OctetScalarLength() int { return s.octetScalarLen }
func (s *BLS12381) OctetPointLength() int  { return s.octetPointLen }
func (s *BLS12381) ExpandLength() int      { return s.expandLen }
func (s *BLS12381) P1() bls12381.G1Affine  { return s.p1 }
func (s *BLS12381) BP2() bls12381.G2Affine { return s.bp2 }

func (s *BLS12381) ExpandMessage(msg, dst []byte, length int) []byte {
	return s.expandMessage(msg, dst, length)
}

func (s *BLS12381) HashToG1(msg, dst []byte) (bls12381.G1Affine, error) {
	if len(dst) == 0 {
		return bls12381.G1Affine{}, errors.New("INVALID: empty domain separation tag")
	}

	const fieldInputLength = 64
	uniformBytes := s.expandMessage(msg, dst, 2*fieldInputLength)

	var u [2]fp.Element
	for index := range u {
		u[index].SetBytes(uniformBytes[index*fieldInputLength : (index+1)*fieldInputLength])
	}

	q0 := bls12381.MapToCurve1(&u[0])
	q1 := bls12381.MapToCurve1(&u[1])
	hash_to_curve.G1Isogeny(&q0.X, &q0.Y)
	hash_to_curve.G1Isogeny(&q1.X, &q1.Y)

	var sum, point bls12381.G1Jac
	sum.FromAffine(&q0)
	point.FromAffine(&q1).AddAssign(&sum)
	point.ClearCofactor(&point)

	var result bls12381.G1Affine
	result.FromJacobian(&point)
	if result.IsInfinity() {
		return result, errors.New("INVALID: hash_to_curve resulted in infinity")
	}
	return result, nil
}

func (s *BLS12381) PointToOctetsG1(point bls12381.G1Affine) []byte {
	encoded := point.Bytes()
	return encoded[:]
}

func (s *BLS12381) PointToOctetsG2(point bls12381.G2Affine) []byte {
	encoded := point.Bytes()
	return encoded[:]
}

func (s *BLS12381) OctetsToPointG1(encoded []byte) (bls12381.G1Affine, error) {
	var point bls12381.G1Affine
	_, err := point.SetBytes(encoded)
	return point, err
}

func (s *BLS12381) OctetsToPointG2(encoded []byte) (bls12381.G2Affine, error) {
	var point bls12381.G2Affine
	_, err := point.SetBytes(encoded)
	return point, err
}

func (s *BLS12381) MultiExponentiationG1(points []bls12381.G1Affine, scalars []fr.Element) (bls12381.G1Affine, error) {
	if len(points) != len(scalars) {
		return bls12381.G1Affine{}, fmt.Errorf("INVALID: multi-exponentiation input length mismatch: %d points, %d scalars", len(points), len(scalars))
	}
	if len(points) == 0 {
		return bls12381.G1Affine{}, errors.New("INVALID: multi-exponentiation inputs cannot be empty")
	}
	result, err := new(bls12381.G1Affine).MultiExp(points, scalars, ecc.MultiExpConfig{})
	if err != nil {
		return bls12381.G1Affine{}, fmt.Errorf("INVALID: multi-exponentiation failed: %w", err)
	}
	return *result, nil
}

func (s *BLS12381) Pair(g1 []bls12381.G1Affine, g2 []bls12381.G2Affine) (bls12381.GT, error) {
	return bls12381.Pair(g1, g2)
}

func (s *BLS12381) RandomBytes(length int) ([]byte, error) {
	result := make([]byte, length)
	_, err := rand.Read(result)
	return result, err
}

// I2OSP encodes value as a big-endian octet string of the requested length.
func I2OSP(value, length int) []byte {
	result := make([]byte, length)
	for index := length - 1; index >= 0; index-- {
		result[index] = byte(value)
		value >>= 8
	}
	return result
}
