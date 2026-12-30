package bbs

import (
	"encoding/hex"

	bls12381 "github.com/consensys/gnark-crypto/ecc/bls12-381"
)

// Implementation provides BBS operations for a configured ciphersuite and interface.
type Implementation struct {
	ciphersuiteID []byte
	apiID         []byte

	octetScalarLength int
	octetPointLength  int
	expandLen         int
	p1Hex             string

	h2gHM2SID                string
	h2SID                    string
	keygenDstID              string
	sigGeneratorSeedID       string
	sigGeneratorDstID        string
	bpMessageGeneratorSeedID string
	messageGeneratorSeedID   string
	mapMsgToScalarAsHashID   string
}

// New returns the default BLS12-381-SHAKE-256 implementation.
func New() *Implementation {
	ciphersuiteID := []byte("BBS_BLS12381G1_XOF:SHAKE-256_SSWU_RO_")
	implementation := &Implementation{
		ciphersuiteID:            ciphersuiteID,
		octetScalarLength:        32,
		octetPointLength:         48,
		expandLen:                48,
		p1Hex:                    "8929dfbc7e6642c4ed9cba0856e493f8b9d7d5fcb0c31ef8fdcd34d50648a56c795e106e9eada6e0bda386b414150755",
		h2gHM2SID:                "H2G_HM2S_",
		h2SID:                    "H2S_",
		keygenDstID:              "KEYGEN_DST_",
		sigGeneratorSeedID:       "SIG_GENERATOR_SEED_",
		sigGeneratorDstID:        "SIG_GENERATOR_DST_",
		bpMessageGeneratorSeedID: "BP_MESSAGE_GENERATOR_SEED",
		messageGeneratorSeedID:   "MESSAGE_GENERATOR_SEED",
		mapMsgToScalarAsHashID:   "MAP_MSG_TO_SCALAR_AS_HASH_",
	}
	implementation.apiID = append(append([]byte{}, ciphersuiteID...), []byte(implementation.h2gHM2SID)...)
	return implementation
}

func (i *Implementation) p1() bls12381.G1Affine {
	p1Bytes, _ := hex.DecodeString(i.p1Hex)
	var p1 bls12381.G1Affine
	p1.SetBytes(p1Bytes)
	return p1
}
