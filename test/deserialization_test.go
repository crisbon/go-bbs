package test

import (
	"encoding/hex"
	"fmt"
	"testing"

	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
	shake256 "github.com/crisbon/go-bbs/internal/bbs/ciphersuite/bls12381_shake256"
	bbs "github.com/crisbon/go-bbs/internal/bbs"
	"github.com/stretchr/testify/require"
)

var suite = shake256.New()
var implementation = bbs.New(suite)

const frModulusHex = "73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001"

func deserializationTestScalarOne() fr.Element {
	var scalar fr.Element
	scalar.SetBytes([]byte{1})
	return scalar
}

func testPointLength() int {
	return len(implementation.PointToOctetsG1(suite.P1()))
}

func testScalarLength() int {
	scalar := deserializationTestScalarOne()
	bytes := scalar.Bytes()
	return len(bytes[:])
}

func testExpandLength() int {
	return testPointLength()
}

func deserializationTestPointBytes(firstByte byte) []byte {
	point := make([]byte, testPointLength())
	point[0] = firstByte
	return point
}

func deserializationTestSignature(t *testing.T) []byte {
	t.Helper()

	signature, err := implementation.SignatureToOctets(suite.P1(), deserializationTestScalarOne())
	require.NoError(t, err)
	return signature
}

func deserializationTestProof(t *testing.T) []byte {
	t.Helper()

	one := deserializationTestScalarOne()
	proof, err := implementation.Serialize(suite.P1(), suite.P1(), suite.P1(), one, one, one, one)
	require.NoError(t, err)
	return proof
}

func TestOctetsToSignatureRejectsInvalidPointAndScalar(t *testing.T) {
	t.Run("identity point", func(t *testing.T) {
		signature := deserializationTestSignature(t)
		copy(signature[:testPointLength()], deserializationTestPointBytes(0xc0))

		_, _, err := implementation.OctetsToSignature(signature)
		require.Error(t, err)
	})

	t.Run("non-subgroup point", func(t *testing.T) {
		signature := deserializationTestSignature(t)
		copy(signature[:testPointLength()], deserializationTestPointBytes(0x80))

		_, _, err := implementation.OctetsToSignature(signature)
		require.Error(t, err)
	})

	t.Run("zero scalar", func(t *testing.T) {
		signature := deserializationTestSignature(t)
		for i := testPointLength(); i < len(signature); i++ {
			signature[i] = 0
		}

		_, _, err := implementation.OctetsToSignature(signature)
		require.Error(t, err)
	})

	t.Run("non-canonical scalar", func(t *testing.T) {
		signature := deserializationTestSignature(t)
		modulus, err := hex.DecodeString(frModulusHex)
		require.NoError(t, err)
		copy(signature[testPointLength():], modulus)

		_, _, err = implementation.OctetsToSignature(signature)
		require.Error(t, err)
	})
}

func TestOctetsToProofRejectsInvalidPoints(t *testing.T) {
	for _, point := range []struct {
		name string
		data []byte
	}{
		{name: "identity", data: deserializationTestPointBytes(0xc0)},
		{name: "non-subgroup", data: deserializationTestPointBytes(0x80)},
	} {
		for i := 0; i < 3; i++ {
			t.Run(fmt.Sprintf("%s point %d", point.name, i), func(t *testing.T) {
				proof := deserializationTestProof(t)
				start := i * testPointLength()
				copy(proof[start:start+testPointLength()], point.data)

				_, err := implementation.OctetsToProof(proof)
				require.Error(t, err)
			})
		}
	}
}

func TestOctetsToProofRejectsInvalidScalars(t *testing.T) {
	modulus, err := hex.DecodeString(frModulusHex)
	require.NoError(t, err)

	for i := 0; i < 4; i++ {
		t.Run(fmt.Sprintf("zero scalar %d", i), func(t *testing.T) {
			proof := deserializationTestProof(t)
			start := 3*testPointLength() + i*testScalarLength()
			for j := 0; j < testScalarLength(); j++ {
				proof[start+j] = 0
			}

			_, err := implementation.OctetsToProof(proof)
			require.Error(t, err)
		})

		t.Run(fmt.Sprintf("non-canonical scalar %d", i), func(t *testing.T) {
			proof := deserializationTestProof(t)
			start := 3*testPointLength() + i*testScalarLength()
			copy(proof[start:start+testScalarLength()], modulus)

			_, err := implementation.OctetsToProof(proof)
			require.Error(t, err)
		})
	}
}
