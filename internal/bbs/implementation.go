package bbs

// Implementation provides BBS operations for a configured ciphersuite and interface.
type Implementation struct {
	ciphersuiteID []byte
	apiID         []byte
}

// New returns the default BLS12-381-SHAKE-256 implementation.
func New() *Implementation {
	ciphersuiteID := []byte(CIPHERSUITE_ID)
	return &Implementation{
		ciphersuiteID: ciphersuiteID,
		apiID:         append(append([]byte{}, ciphersuiteID...), []byte(H2G_HM2S_ID)...),
	}
}
