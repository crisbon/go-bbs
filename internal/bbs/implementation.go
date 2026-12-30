package bbs

import (
	bls12381 "github.com/consensys/gnark-crypto/ecc/bls12-381"

	"github.com/crisbon/go-bbs/internal/bbs/ciphersuite"
)

// Implementation provides BBS operations for a configured ciphersuite and interface.
type Implementation struct {
	ciphersuite ciphersuite.Ciphersuite
	apiID       []byte

	h2gHM2SID                string
	h2SID                    string
	keygenDstID              string
	sigGeneratorSeedID       string
	sigGeneratorDstID        string
	bpMessageGeneratorSeedID string
	messageGeneratorSeedID   string
	mapMsgToScalarAsHashID   string
}

// New returns a BBS implementation using the supplied ciphersuite.
func New(suite ciphersuite.Ciphersuite) *Implementation {
	implementation := &Implementation{
		ciphersuite:              suite,
		h2gHM2SID:                "H2G_HM2S_",
		h2SID:                    "H2S_",
		keygenDstID:              "KEYGEN_DST_",
		sigGeneratorSeedID:       "SIG_GENERATOR_SEED_",
		sigGeneratorDstID:        "SIG_GENERATOR_DST_",
		bpMessageGeneratorSeedID: "BP_MESSAGE_GENERATOR_SEED",
		messageGeneratorSeedID:   "MESSAGE_GENERATOR_SEED",
		mapMsgToScalarAsHashID:   "MAP_MSG_TO_SCALAR_AS_HASH_",
	}
	implementation.apiID = append(append([]byte{}, suite.ID()...), []byte(implementation.h2gHM2SID)...)
	return implementation
}

func (i *Implementation) p1() bls12381.G1Affine {
	return i.ciphersuite.P1()
}
