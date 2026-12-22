// Copyright 2026 Matthew Holt
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//go:build go1.27

package acmez

import (
	"crypto/fips140"
	"crypto/mldsa"
	"testing"

	"github.com/mholt/acmez/v3/acme"
)

func TestTLSALPN01ChallengeCertMLDSA(t *testing.T) {
	if fips140.Version() == "v1.0.0" {
		t.Skip("ML-DSA unavailable in Go Cryptographic Module v1.0.0")
	}
	challenge := acme.Challenge{
		Identifier:       acme.Identifier{Type: "dns", Value: "example.com"},
		KeyAuthorization: "token.thumbprint",
	}
	key, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatal(err)
	}
	cert, err := TLSALPN01ChallengeCertWithSigner(challenge, key)
	if err != nil {
		t.Fatal(err)
	}
	if !key.PublicKey().Equal(cert.Leaf.PublicKey) {
		t.Fatal("expected the supplied ML-DSA public key in the challenge certificate")
	}
	testChallengeHandshake(t, cert, challenge)
}
