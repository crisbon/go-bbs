package test

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"testing"

	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
	"github.com/crisbon/go-bbs/pkg/bbs"
	"github.com/stretchr/testify/require"
)

type fixtureResult struct {
	Valid bool `json:"valid"`
}

type signatureFixture struct {
	CaseName        string `json:"caseName"`
	SignerPublicKey string `json:"signerPublicKey"`
	SignerKeyPair   *struct {
		SecretKey string `json:"secretKey"`
		PublicKey string `json:"publicKey"`
	} `json:"signerKeyPair"`
	Header    string        `json:"header"`
	Messages  []string      `json:"messages"`
	Signature string        `json:"signature"`
	Result    fixtureResult `json:"result"`
}

type keyPairFixture struct {
	KeyMaterial string `json:"keyMaterial"`
	KeyInfo     string `json:"keyInfo"`
	KeyDst      string `json:"keyDst"`
	KeyPair     struct {
		SecretKey string `json:"secretKey"`
		PublicKey string `json:"publicKey"`
	} `json:"keyPair"`
}

type proofFixture struct {
	CaseName           string        `json:"caseName"`
	SignerPublicKey    string        `json:"signerPublicKey"`
	Signature          string        `json:"signature"`
	Header             string        `json:"header"`
	PresentationHeader string        `json:"presentationHeader"`
	Messages           []string      `json:"messages"`
	DisclosedIndexes   []int         `json:"disclosedIndexes"`
	Proof              string        `json:"proof"`
	Result             fixtureResult `json:"result"`
}

func decodeFixtureHex(t *testing.T, value string) []byte {
	t.Helper()
	decoded, err := hex.DecodeString(value)
	require.NoError(t, err)
	return decoded
}

func decodeFixtureMessages(t *testing.T, values []string) [][]byte {
	t.Helper()
	messages := make([][]byte, len(values))
	for i, value := range values {
		messages[i] = decodeFixtureHex(t, value)
	}
	return messages
}

func disclosedFixtureMessages(t *testing.T, values []string, indexes []int) [][]byte {
	t.Helper()
	messages := decodeFixtureMessages(t, values)
	disclosed := make([][]byte, len(indexes))
	for i, index := range indexes {
		require.GreaterOrEqual(t, index, 0)
		require.Less(t, index, len(messages))
		disclosed[i] = messages[index]
	}
	return disclosed
}
func readFixture[T any](t *testing.T, path string) T {
	t.Helper()
	data, err := os.ReadFile(path)
	require.NoError(t, err)
	var fixture T
	require.NoError(t, json.Unmarshal(data, &fixture))
	return fixture
}

func fixtureFiles(t *testing.T, pattern string) []string {
	return fixtureFilesForSuite(t, "bls12-381-shake-256", pattern)
}

func fixtureFilesForSuite(t *testing.T, suite, pattern string) []string {
	t.Helper()
	files, err := filepath.Glob(filepath.Join("testdata", "fixture_data", suite, pattern))
	require.NoError(t, err)
	sort.Strings(files)
	require.NotEmpty(t, files)
	return files
}

func TestDraft15SHAKE256SignatureFixtures(t *testing.T) {
	implementation := bbs.NewBBS(bbs.BLS12381SHAKE256)
	for _, path := range fixtureFiles(t, "signature/*.json") {
		fixture := readFixture[signatureFixture](t, path)
		t.Run(filepath.Base(path)+"/"+fixture.CaseName, func(t *testing.T) {
			valid, err := implementation.Verify(
				decodeFixtureHex(t, fixture.SignerKeyPairOrPublicKey()),
				decodeFixtureHex(t, fixture.Signature),
				decodeFixtureHex(t, fixture.Header),
				decodeFixtureMessages(t, fixture.Messages),
			)
			if fixture.Result.Valid {
				require.NoError(t, err)
			}
			require.Equal(t, fixture.Result.Valid, valid)

			if fixture.Result.Valid && fixture.SignerKeyPair != nil {
				var sk fr.Element
				sk.SetBytes(decodeFixtureHex(t, fixture.SignerKeyPair.SecretKey))
				signature, err := implementation.Sign(sk, decodeFixtureHex(t, fixture.SignerKeyPair.PublicKey), decodeFixtureHex(t, fixture.Header), decodeFixtureMessages(t, fixture.Messages))
				require.NoError(t, err)
				require.Equal(t, decodeFixtureHex(t, fixture.Signature), signature)
			}
		})
	}
}

func (f signatureFixture) SignerKeyPairOrPublicKey() string {
	if f.SignerKeyPair != nil {
		return f.SignerKeyPair.PublicKey
	}
	return f.SignerPublicKey
}

func TestDraft15SHA256KeyPairFixture(t *testing.T) {
	implementation := bbs.NewBBS(bbs.BLS12381SHA256)
	fixture := readFixture[keyPairFixture](t, filepath.Join("testdata", "fixture_data", "bls12-381-sha-256", "keypair.json"))

	sk, err := implementation.KeyGen(
		decodeFixtureHex(t, fixture.KeyMaterial),
		decodeFixtureHex(t, fixture.KeyInfo),
		decodeFixtureHex(t, fixture.KeyDst),
	)
	require.NoError(t, err)
	var expectedSK fr.Element
	expectedSK.SetBytes(decodeFixtureHex(t, fixture.KeyPair.SecretKey))
	require.True(t, sk.Equal(&expectedSK))

	pk, err := implementation.SkToPk(sk)
	require.NoError(t, err)
	require.Equal(t, decodeFixtureHex(t, fixture.KeyPair.PublicKey), pk)
}

func TestDraft15SHA256SignatureFixtures(t *testing.T) {
	implementation := bbs.NewBBS(bbs.BLS12381SHA256)
	for _, path := range fixtureFilesForSuite(t, "bls12-381-sha-256", "signature/*.json") {
		fixture := readFixture[signatureFixture](t, path)
		t.Run(filepath.Base(path)+"/"+fixture.CaseName, func(t *testing.T) {
			valid, err := implementation.Verify(
				decodeFixtureHex(t, fixture.SignerKeyPairOrPublicKey()),
				decodeFixtureHex(t, fixture.Signature),
				decodeFixtureHex(t, fixture.Header),
				decodeFixtureMessages(t, fixture.Messages),
			)
			if fixture.Result.Valid {
				require.NoError(t, err)
			}
			require.Equal(t, fixture.Result.Valid, valid)

			if fixture.Result.Valid && fixture.SignerKeyPair != nil {
				var sk fr.Element
				sk.SetBytes(decodeFixtureHex(t, fixture.SignerKeyPair.SecretKey))
				signature, err := implementation.Sign(sk, decodeFixtureHex(t, fixture.SignerKeyPair.PublicKey), decodeFixtureHex(t, fixture.Header), decodeFixtureMessages(t, fixture.Messages))
				require.NoError(t, err)
				require.Equal(t, decodeFixtureHex(t, fixture.Signature), signature)
			}
		})
	}
}

func TestDraft15SHA256ProofFixtures(t *testing.T) {
	implementation := bbs.NewBBS(bbs.BLS12381SHA256)
	for _, path := range fixtureFilesForSuite(t, "bls12-381-sha-256", "proof/*.json") {
		fixture := readFixture[proofFixture](t, path)
		t.Run(filepath.Base(path)+"/"+fixture.CaseName, func(t *testing.T) {
			valid, err := implementation.ProofVerify(
				decodeFixtureHex(t, fixture.SignerPublicKey),
				decodeFixtureHex(t, fixture.Proof),
				decodeFixtureHex(t, fixture.Header),
				decodeFixtureHex(t, fixture.PresentationHeader),
				disclosedFixtureMessages(t, fixture.Messages, fixture.DisclosedIndexes),
				fixture.DisclosedIndexes,
			)
			if fixture.Result.Valid {
				require.NoError(t, err)
			}
			require.Equal(t, fixture.Result.Valid, valid)
		})
	}
}
