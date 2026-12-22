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

package acmez_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/fips140"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"testing"

	"code.pfad.fr/check"
	"github.com/mholt/acmez/v3"
	"github.com/mholt/acmez/v3/acme"
)

func TestPebbleMLDSA(t *testing.T) {
	if fips140.Version() == "v1.0.0" {
		t.Skip("ML-DSA is unavailable in Go Cryptographic Module v1.0.0")
	}
	port, solver := newHttpSolver(t)
	client, _ := newAcmeClient(t, port, 0, "mldsa")
	c := acmez.Client{
		Client:           client,
		ChallengeSolvers: map[string]acmez.Solver{acme.ChallengeTypeHTTP01: solver},
	}

	obtain := func(t *testing.T, account acme.Account, params mldsa.Parameters) (*x509.Certificate, *mldsa.PrivateKey) {
		t.Helper()
		// HTTP-01 lets Pebble independently verify the account JWK thumbprint.
		certKey, err := mldsa.GenerateKey(params)
		check.Equal(t, nil, err).Fatal()
		chains, err := c.ObtainCertificateForSANs(t.Context(), account, certKey, []string{"127.0.0.1"})
		check.Equal(t, nil, err).Fatal()
		check.Equal(t, 1, len(chains)).Fatal()
		chain := chains[0]
		leafPEM, rest := pem.Decode(chain.ChainPEM)
		issuerPEM, _ := pem.Decode(rest)
		if leafPEM == nil || issuerPEM == nil {
			t.Fatal("expected leaf and issuer certificates")
		}
		leaf, err := x509.ParseCertificate(leafPEM.Bytes)
		check.Equal(t, nil, err).Fatal()
		check.Equal(t, true, certKey.PublicKey().Equal(leaf.PublicKey))
		issuer, err := x509.ParseCertificate(issuerPEM.Bytes)
		check.Equal(t, nil, err).Fatal()
		check.Equal(t, nil, leaf.CheckSignatureFrom(issuer))

		id, err := acme.ARIUniqueIdentifier(leaf)
		check.Equal(t, nil, err).Fatal()
		if chain.RenewalInfo == nil {
			t.Fatal("missing renewal information")
		}
		check.Equal(t, id, chain.RenewalInfo.UniqueIdentifier)
		return leaf, certKey
	}

	for _, params := range []mldsa.Parameters{mldsa.MLDSA44(), mldsa.MLDSA65(), mldsa.MLDSA87()} {
		t.Run(params.String(), func(t *testing.T) {
			ctx := t.Context()
			accountKey, err := mldsa.GenerateKey(params)
			check.Equal(t, nil, err).Fatal()
			account, err := c.NewAccount(ctx, acme.Account{
				TermsOfServiceAgreed: true,
				PrivateKey:           accountKey,
			})
			check.Equal(t, nil, err).Fatal()

			leaf, certKey := obtain(t, account, params)
			check.Equal(t, nil, c.RevokeCertificate(ctx, acme.Account{}, leaf, certKey, acme.ReasonUnspecified))
		})
	}

	t.Run("rollover", func(t *testing.T) {
		ctx := t.Context()
		oldKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
		check.Equal(t, nil, err).Fatal()
		account, err := c.NewAccount(ctx, acme.Account{
			TermsOfServiceAgreed: true,
			PrivateKey:           oldKey,
		})
		check.Equal(t, nil, err).Fatal()
		location := account.Location
		digest := func(a acme.Account) string {
			t.Helper()
			d, err := acme.DNSPersist01AccountDigest(a, "example.com")
			check.Equal(t, nil, err).Fatal()
			return d
		}

		// Exercise ML-DSA in both the inner and outer keyChange signatures.
		for _, params := range []mldsa.Parameters{mldsa.MLDSA44(), mldsa.MLDSA65()} {
			newKey, err := mldsa.GenerateKey(params)
			check.Equal(t, nil, err).Fatal()
			check.Equal(t, nil, c.VerifyAccount(ctx, account)).Fatal()
			next := account
			next.PrivateKey = newKey
			staged := digest(next)
			if staged == digest(account) {
				t.Fatal("DNS-PERSIST digest did not change with the account key")
			}
			account, err = c.AccountKeyRollover(ctx, account, newKey)
			check.Equal(t, nil, err).Fatal()
			found, err := c.GetAccount(ctx, acme.Account{PrivateKey: newKey})
			check.Equal(t, nil, err).Fatal()
			check.Equal(t, location, found.Location)
			check.Equal(t, staged, digest(found))
		}

		leaf, _ := obtain(t, account, mldsa.MLDSA44())
		check.Equal(t, nil, c.RevokeCertificate(ctx, account, leaf, nil, acme.ReasonUnspecified))
	})
}
