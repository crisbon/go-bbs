package bbs

import (
	"errors"
	"fmt"

	bls12381 "github.com/consensys/gnark-crypto/ecc/bls12-381"
)

func (i *Implementation) CreateP1() (bls12381.G1Affine, error) {
	ciphersuiteID := i.ciphersuite.ID()

	seedDST := append(append([]byte{}, ciphersuiteID...), []byte(i.h2gHM2SID+i.sigGeneratorSeedID)...)
	generatorDST := append(append([]byte{}, ciphersuiteID...), []byte(i.h2gHM2SID+i.sigGeneratorDstID)...)
	generatorSeed := append(append([]byte{}, ciphersuiteID...), []byte(i.h2gHM2SID+i.bpMessageGeneratorSeedID)...)

	v := i.ciphersuite.ExpandMessage(generatorSeed, seedDST, i.ciphersuite.ExpandLength())
	v = i.ciphersuite.ExpandMessage(append(v, I2OSP(1, 8)...), seedDST, i.ciphersuite.ExpandLength())

	p1, err := i.ciphersuite.HashToG1(v, generatorDST)
	if err != nil {
		return bls12381.G1Affine{}, fmt.Errorf("INVALID: hash_to_curve failed: %w", err)
	}
	if p1.IsInfinity() {
		return bls12381.G1Affine{}, errors.New("INVALID: P1 cannot be infinity")
	}
	return p1, nil
}

// More efficient, cached version.
func (i *Implementation) GetP1() bls12381.G1Affine {
	return i.ciphersuite.P1()
}

func (i *Implementation) CreateGenerators(count uint64, apiID []byte) ([]bls12381.G1Affine, error) {
	if apiID == nil {
		apiID = []byte{}
	}
	if count == 0 {
		return []bls12381.G1Affine{}, nil
	}

	seedDST := append(append([]byte{}, apiID...), []byte(i.sigGeneratorSeedID)...)
	generatorDST := append(append([]byte{}, apiID...), []byte(i.sigGeneratorDstID)...)
	generatorSeed := append(append([]byte{}, apiID...), []byte(i.messageGeneratorSeedID)...)

	v := i.ciphersuite.ExpandMessage(generatorSeed, seedDST, i.ciphersuite.ExpandLength())
	generators := make([]bls12381.G1Affine, 0, count)

	for j := uint64(1); j <= count; j++ {
		v = i.ciphersuite.ExpandMessage(append(v, I2OSP(int(j), 8)...), seedDST, i.ciphersuite.ExpandLength())
		generatorI, err := i.ciphersuite.HashToG1(v, generatorDST)
		if err != nil {
			return generators, fmt.Errorf("INVALID: hash_to_curve failed at index %d: %w", j-1, err)
		}
		if generatorI.IsInfinity() {
			return generators, fmt.Errorf("INVALID: generator %d is infinity", j-1)
		}
		generators = append(generators, generatorI)
	}
	return generators, nil
}
