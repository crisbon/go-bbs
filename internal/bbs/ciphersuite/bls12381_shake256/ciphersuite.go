package bls12381_shake256

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"

	"github.com/consensys/gnark-crypto/ecc"
	bls12381 "github.com/consensys/gnark-crypto/ecc/bls12-381"
	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
	"golang.org/x/crypto/sha3"
)

// Ciphersuite is the BLS12-381-SHAKE-256 implementation of the BBS ciphersuite interface.
type Ciphersuite struct {
	id             []byte
	octetScalarLen int
	octetPointLen  int
	expandLen      int
	p1             bls12381.G1Affine
	bp2            bls12381.G2Affine
}

// New returns the BLS12-381-SHAKE-256 ciphersuite.
func New() *Ciphersuite {
	_, _, _, bp2 := bls12381.Generators()
	p1Bytes, err := hex.DecodeString("8929dfbc7e6642c4ed9cba0856e493f8b9d7d5fcb0c31ef8fdcd34d50648a56c795e106e9eada6e0bda386b414150755")
	if err != nil {
		panic(err)
	}
	var p1 bls12381.G1Affine
	if _, err := p1.SetBytes(p1Bytes); err != nil {
		panic(err)
	}
	return &Ciphersuite{
		id:             []byte("BBS_BLS12381G1_XOF:SHAKE-256_SSWU_RO_"),
		octetScalarLen: 32,
		octetPointLen:  48,
		expandLen:      48,
		p1:             p1,
		bp2:            bp2,
	}
}

func (s *Ciphersuite) ID() []byte             { return append([]byte(nil), s.id...) }
func (s *Ciphersuite) OctetScalarLength() int { return s.octetScalarLen }
func (s *Ciphersuite) OctetPointLength() int  { return s.octetPointLen }
func (s *Ciphersuite) ExpandLength() int      { return s.expandLen }
func (s *Ciphersuite) P1() bls12381.G1Affine  { return s.p1 }
func (s *Ciphersuite) BP2() bls12381.G2Affine { return s.bp2 }

func (s *Ciphersuite) ExpandMessage(msg, dst []byte, length int) []byte {
	shake := sha3.NewShake256()
	shake.Write(msg)
	shake.Write(i2osp(length, 2))
	dstPrime := append(append([]byte{}, dst...), byte(len(dst)))
	shake.Write(dstPrime)
	output := make([]byte, length)
	shake.Read(output)
	return output
}

func (s *Ciphersuite) HashToG1(msg, dst []byte) (bls12381.G1Affine, error) {
	return hashToG1(msg, dst, s.ExpandMessage)
}

func (s *Ciphersuite) PointToOctetsG1(point bls12381.G1Affine) []byte {
	encoded := point.Bytes()
	return encoded[:]
}

func (s *Ciphersuite) PointToOctetsG2(point bls12381.G2Affine) []byte {
	encoded := point.Bytes()
	return encoded[:]
}

func (s *Ciphersuite) OctetsToPointG1(encoded []byte) (bls12381.G1Affine, error) {
	var point bls12381.G1Affine
	_, err := point.SetBytes(encoded)
	return point, err
}

func (s *Ciphersuite) OctetsToPointG2(encoded []byte) (bls12381.G2Affine, error) {
	var point bls12381.G2Affine
	_, err := point.SetBytes(encoded)
	return point, err
}

func (s *Ciphersuite) MultiExponentiationG1(points []bls12381.G1Affine, scalars []fr.Element) (bls12381.G1Affine, error) {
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

func (s *Ciphersuite) Pair(g1 []bls12381.G1Affine, g2 []bls12381.G2Affine) (bls12381.GT, error) {
	return bls12381.Pair(g1, g2)
}

func (s *Ciphersuite) RandomBytes(length int) ([]byte, error) {
	result := make([]byte, length)
	_, err := rand.Read(result)
	return result, err
}

func i2osp(value, length int) []byte {
	result := make([]byte, length)
	for index := length - 1; index >= 0; index-- {
		result[index] = byte(value)
		value >>= 8
	}
	return result
}
