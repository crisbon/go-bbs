# go-bbs

A Go implementation of the BBS Signature Scheme, IRTF CFRG draft-15.

This project implements [The BBS Signature Scheme, draft-15](https://datatracker.ietf.org/doc/draft-irtf-cfrg-bbs-signatures/15/),
 published by the IRTF Crypto Forum Research Group (CFRG).

BBS signatures allow a signer to sign multiple messages using a single signature. A signature holder can subsequently generate
 zero-knowledge proofs of signature possession while selectively disclosing individual signed messages.

## Table of Contents

- [Background](#background)
- [Install](#install)
- [Usage](#usage)
- [Specification](#specification)
- [Contributing](#contributing)
- [License](#license)

## Background

BBS signatures support privacy-preserving applications such as digital credentials, where holders need to demonstrate selected
 attributes without revealing all of their signed information.

For example, a holder can disclose their membership status without revealing their name or membership number, provided these attributes
 were signed as separate messages.

## Install

Install the Go version specified in [go.mod](go.mod).

From the repository root, download the dependencies:

```sh
go mod download
```

## Usage

The BBS signature scheme defines the following operations:

| Operation | Description |
| --- | --- |
| `KeyGen` | Generate a secret key. |
| `SkToPk` | Derive a public key from a secret key. |
| `Sign` | Sign an ordered list of messages. |
| `Verify` | Verify a signature against the signed messages. |
| `ProofGen` | Generate a proof with selective disclosure. |
| `ProofVerify` | Verify a proof against the disclosed messages. |

To run the test suite:

```sh
go test ./...
```

## Specification

This implementation targets **draft-15** of the BBS Signature Scheme.

- [Internet-Draft](https://datatracker.ietf.org/doc/draft-irtf-cfrg-bbs-signatures/15/)
- [Specification (HTML)](https://www.ietf.org/archive/id/draft-irtf-cfrg-bbs-signatures-15.html)
- [Security considerations](https://www.ietf.org/archive/id/draft-irtf-cfrg-bbs-signatures-15.html#name-security-considerations)

The specification is an Internet-Draft and may change. Compatibility with other revisions should not be assumed.

## Contributing

Issues and pull requests are welcome.

Before submitting a pull request, format the code and run the tests:

```sh
go fmt ./...
go test ./...
```

## License

This project is licensed under the [Zero-Clause BSD License (0BSD)](LICENSE). Copyright (C) 2026 by crisbon.
