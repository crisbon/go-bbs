package bls12381_sha256

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"testing"

	bls12381 "github.com/consensys/gnark-crypto/ecc/bls12-381"
	"github.com/stretchr/testify/require"
)

func TestCiphersuiteParameters(t *testing.T) {
	suite := New()
	require.Equal(t, []byte("BBS_BLS12381G1_XMD:SHA-256_SSWU_RO_"), suite.ID())
	require.Equal(t, 32, suite.OctetScalarLength())
	require.Equal(t, 48, suite.OctetPointLength())
	require.Equal(t, 48, suite.ExpandLength())

	p1, err := hex.DecodeString("a8ce256102840821a3e94ea9025e4662b205762f9776b3a766c872b948f1fd225e7c59698588e70d11406d161b4e28c9")
	require.NoError(t, err)
	require.Equal(t, p1, suite.PointToOctetsG1(suite.P1()))
}

func TestExpandMessageXMDRFC9380(t *testing.T) {
	suite := New()
	dst := []byte("QUUX-V01-CS02-with-expander-SHA256-128")

	for _, test := range []struct {
		length   int
		expected string
	}{
		{32, "68a985b87eb6b46952128911f2a4412bbc302a9d759667f87f7a21d803f07235"},
		{128, "af84c27ccfd45d41914fdff5df25293e221afc53d8ad2ac06d5e3e29485dadbee0d121587713a3e0dd4d5e69e93eb7cd4f5df4cd103e188cf60cb02edc3edf18eda8576c412b18ffb658e3dd6ec849469b979d444cf7b26911a08e63cf31f9dcc541708d3491184472c2c29bb749d4286b004ceb5ee6b9a7fa5b646c993f0ced"},
	} {
		expected, err := hex.DecodeString(test.expected)
		require.NoError(t, err)
		require.Equal(t, expected, suite.ExpandMessage(nil, dst, test.length))
	}
}

func TestExpandMessageXMDOversizeDST(t *testing.T) {
	suite := New()
	dst := bytes.Repeat([]byte{0xa5}, 256)
	oversizeDST := append([]byte("H2C-OVERSIZE-DST-"), dst...)
	dstHash := sha256.Sum256(oversizeDST)

	require.Equal(t, suite.ExpandMessage([]byte("message"), dstHash[:], 96), suite.ExpandMessage([]byte("message"), dst, 96))
}

func TestHashToG1MatchesRFC9380Implementation(t *testing.T) {
	dst := []byte("QUUX-V01-CS02-with-BLS12381G1_XMD:SHA-256_SSWU_RO_")
	got, err := New().HashToG1([]byte("abc"), dst)
	require.NoError(t, err)

	want, err := bls12381.HashToG1([]byte("abc"), dst)
	require.NoError(t, err)
	require.Equal(t, want, got)
}
