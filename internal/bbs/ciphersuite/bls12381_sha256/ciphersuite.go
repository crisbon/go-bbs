package bls12381_sha256

import (
	"crypto/sha256"

	"github.com/crisbon/go-bbs/internal/bbs/ciphersuite"
)

// Ciphersuite is the BLS12-381-SHA-256 implementation of the BBS ciphersuite interface.
type Ciphersuite = ciphersuite.BLS12381

// New returns the BLS12-381-SHA-256 ciphersuite.
func New() *Ciphersuite {
	return ciphersuite.NewBLS12381(
		"BBS_BLS12381G1_XMD:SHA-256_SSWU_RO_",
		"a8ce256102840821a3e94ea9025e4662b205762f9776b3a766c872b948f1fd225e7c59698588e70d11406d161b4e28c9",
		expandMessageXMD,
	)
}

// expandMessageXMD implements expand_message_xmd with SHA-256 (RFC 9380, Section 5.3.1).
func expandMessageXMD(msg, dst []byte, length int) []byte {
	const hashSize = sha256.Size
	const maxOutputLength = 65535

	if length < 0 || length > maxOutputLength {
		return nil
	}
	ell := (length + hashSize - 1) / hashSize
	if ell > 255 {
		return nil
	}
	if length == 0 {
		return []byte{}
	}

	if len(dst) > 255 {
		oversizeDST := append([]byte("H2C-OVERSIZE-DST-"), dst...)
		dstHash := sha256.Sum256(oversizeDST)
		dst = dstHash[:]
	}
	dstPrime := append(append([]byte(nil), dst...), byte(len(dst)))

	h := sha256.New()
	_, _ = h.Write(make([]byte, h.BlockSize()))
	_, _ = h.Write(msg)
	_, _ = h.Write(ciphersuite.I2OSP(length, 2))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write(dstPrime)
	b0 := h.Sum(nil)

	h.Reset()
	_, _ = h.Write(b0)
	_, _ = h.Write([]byte{1})
	_, _ = h.Write(dstPrime)
	previous := h.Sum(nil)

	uniformBytes := make([]byte, length)
	copied := copy(uniformBytes, previous)
	for block := 2; block <= ell; block++ {
		var xor [hashSize]byte
		for index := range xor {
			xor[index] = b0[index] ^ previous[index]
		}
		h.Reset()
		_, _ = h.Write(xor[:])
		_, _ = h.Write([]byte{byte(block)})
		_, _ = h.Write(dstPrime)
		previous = h.Sum(nil)
		copied += copy(uniformBytes[copied:], previous)
	}
	return uniformBytes
}
