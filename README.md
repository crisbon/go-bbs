# go-bbs

A Go implementation of the BBS signature scheme and selective-disclosure proofs for IRTF CFRG draft-15.

`go-bbs` is an importable Go library for signing an ordered list of messages with one BBS signature. A holder can use that signature to produce a zero-knowledge proof that selectively discloses only chosen messages.

## Table of Contents

- [Security](#security)
- [Background](#background)
- [Install](#install)
- [Usage](#usage)
- [Specification](#specification)
- [API](#api)
- [Maintainers](#maintainers)
- [Contributing](#contributing)
- [License](#license)

## Security

This project implements a cryptographic protocol and is currently tied to draft-15 of the BBS signature specification. It has not been independently audited. Do not use it for production security-sensitive applications without reviewing the implementation and its dependencies.

Please report suspected vulnerabilities privately to the maintainer rather than opening a public issue.

## Background

BBS signatures are useful for privacy-preserving credentials and other applications where a signer needs to bind several attributes while a holder later reveals only a subset of them. Messages are signed in order; their positions are part of the signature and proof protocol.

This package uses `gnark-crypto` for the BLS12-381 field and elliptic-curve operations. The implementation follows the [BBS Signature Scheme draft-15](https://datatracker.ietf.org/doc/draft-irtf-cfrg-bbs-signatures/15/).

## Install

The package requires Go 1.23 or newer. Import it from its module path:

```sh
go get github.com/crisbon/go-bbs/pkg/bbs
```

To work on the repository itself, clone it and download its dependencies:

```sh
git clone https://github.com/crisbon/go-bbs.git
cd go-bbs
go mod download
```

## Usage

Create an implementation with one of the supported ciphersuites. The example below generates a key pair, signs two messages, and verifies the signature.

```go
package main

import (
	"fmt"
	"log"

	"github.com/crisbon/go-bbs/pkg/bbs"
)

func main() {
	implementation := bbs.NewBBS(bbs.BLS12381SHAKE256)

	secretKey, err := implementation.KeyGen(
		[]byte("application-specific key material"),
		[]byte("application-specific key info"),
		nil,
	)
	if err != nil {
		log.Fatal(err)
	}

	publicKey, err := implementation.SkToPk(secretKey)
	if err != nil {
		log.Fatal(err)
	}

	messages := [][]byte{
		[]byte("Alice"),
		[]byte("member"),
	}
	signature, err := implementation.Sign(secretKey, publicKey, nil, messages)
	if err != nil {
		log.Fatal(err)
	}

	valid, err := implementation.Verify(publicKey, signature, nil, messages)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(valid) // true
}
```

`nil` headers are treated as empty headers. For selective disclosure, call `ProofGen` with the zero-based indexes to disclose, then pass the resulting proof and the messages at those same indexes to `ProofVerify`:

```go
proof, err := implementation.ProofGen(
	publicKey,
	signature,
	nil,                 // header
	nil,                 // presentation header
	messages,
	[]int{1},            // disclose "member", the second message
)
if err != nil {
	log.Fatal(err)
}

valid, err = implementation.ProofVerify(
	publicKey,
	proof,
	nil,                 // header
	nil,                 // presentation header
	[][]byte{messages[1]},
	[]int{1},
)
if err != nil {
	log.Fatal(err)
}
fmt.Println(valid) // true
```

Supported ciphersuites:

- `bbs.BLS12381SHAKE256`: BLS12-381 with SHAKE-256.
- `bbs.BLS12381SHA256`: BLS12-381 with SHA-256.

Run the test suite from the repository root with:

```sh
go test ./...
```

## Specification

This implementation targets **draft-15** of the BBS Signature Scheme. The repository also includes a local copy at [`docs/specs/draft-irtf-cfrg-bbs-signatures-15.txt`](docs/specs/draft-irtf-cfrg-bbs-signatures-15.txt).

- [Internet-Draft](https://datatracker.ietf.org/doc/draft-irtf-cfrg-bbs-signatures/15/)
- [Specification (HTML)](https://www.ietf.org/archive/id/draft-irtf-cfrg-bbs-signatures-15.html)
- [Security considerations](https://www.ietf.org/archive/id/draft-irtf-cfrg-bbs-signatures-15.html#name-security-considerations)

The specification is an Internet-Draft and may change. Compatibility with other revisions should not be assumed.

## API

The public package is [`github.com/crisbon/go-bbs/pkg/bbs`](pkg/bbs).

- `NewBBS(suite Ciphersuite) BBS` creates an implementation for a supported ciphersuite.
- `KeyGen(keyMaterial, keyInfo, keyDst []byte) (fr.Element, error)` derives a secret key. `keyMaterial` must provide application-specific key material; `keyInfo` and `keyDst` are optional inputs defined by the specification.
- `SkToPk(sk fr.Element) ([]byte, error)` derives the serialized public key.
- `Sign(sk fr.Element, pkBytes, header []byte, messages [][]byte) ([]byte, error)` signs the ordered message list.
- `Verify(pkBytes, signature, header []byte, messages [][]byte) (bool, error)` verifies a signature against the same ordered message list and header.
- `ProofGen(pkBytes, signature, header, ph []byte, messages [][]byte, disclosedIndexes []int) ([]byte, error)` creates a selective-disclosure proof. `disclosedIndexes` contains zero-based indexes into `messages`.
- `ProofVerify(pkBytes, proof, header, ph []byte, disclosedMessages [][]byte, disclosedIndexes []int) (bool, error)` verifies a proof. `disclosedMessages` must correspond to `disclosedIndexes` in the same order.

Headers are part of the signed or proven context. Use the same header in the corresponding signing and verification calls. `ph` is the presentation header used by proof generation and verification.

## Maintainers

- [crisbon](https://github.com/crisbon)

## Contributing

Questions, bug reports, and feature requests can be submitted through the [GitHub issue tracker](https://github.com/crisbon/go-bbs/issues). Pull requests are welcome.

Before opening a pull request, format the code and run the test suite:

```sh
go fmt ./...
go test ./...
```

Please keep changes focused and include tests for behavior changes. Because this is cryptographic software, specification references and test vectors are especially useful when reporting a problem.

## License

[0BSD](LICENSE) (C) [crisbon](https://github.com/crisbon)
