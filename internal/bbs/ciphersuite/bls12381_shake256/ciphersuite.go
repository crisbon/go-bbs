package bls12381_shake256

import (
	"golang.org/x/crypto/sha3"

	"github.com/crisbon/go-bbs/internal/bbs/ciphersuite"
)

// Ciphersuite is the BLS12-381-SHAKE-256 implementation of the BBS ciphersuite interface.
type Ciphersuite = ciphersuite.BLS12381

// New returns the BLS12-381-SHAKE-256 ciphersuite.
func New() *Ciphersuite {
	return ciphersuite.NewBLS12381(
		"BBS_BLS12381G1_XOF:SHAKE-256_SSWU_RO_",
		"8929dfbc7e6642c4ed9cba0856e493f8b9d7d5fcb0c31ef8fdcd34d50648a56c795e106e9eada6e0bda386b414150755",
		expandMessageXOF,
	)
}

func expandMessageXOF(msg, dst []byte, length int) []byte {
	shake := sha3.NewShake256()
	_, _ = shake.Write(msg)
	_, _ = shake.Write(ciphersuite.I2OSP(length, 2))
	dstPrime := append(append([]byte(nil), dst...), byte(len(dst)))
	_, _ = shake.Write(dstPrime)
	output := make([]byte, length)
	_, _ = shake.Read(output)
	return output
}
