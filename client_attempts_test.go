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

package acmez

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/mholt/acmez/v3/acme"
)

type nopSolver struct{}

func (nopSolver) Present(context.Context, acme.Challenge) error { return nil }
func (nopSolver) CleanUp(context.Context, acme.Challenge) error { return nil }

// If every attempt fails with an error that could be retried with yet another
// challenge type, the caller must get that error, and the order must not be
// finalized.
func TestObtainCertificateAttemptsExhausted(t *testing.T) {
	types := []string{
		acme.ChallengeTypeHTTP01, acme.ChallengeTypeDNS01,
		acme.ChallengeTypeTLSALPN01, acme.ChallengeTypeDNSAccount01,
	}
	identifier := acme.Identifier{Type: "dns", Value: "example.com"}
	var orders, finalizations int
	attempted := false

	mux := http.NewServeMux()
	srv := httptest.NewServer(mux)
	defer srv.Close()
	respond := func(path string, value func() any) {
		mux.HandleFunc(path, func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Replay-Nonce", "bm9uY2U")
			w.Header().Set("Location", srv.URL+path)
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(value())
		})
	}
	order := acme.Order{
		Status:         acme.StatusPending,
		Identifiers:    []acme.Identifier{identifier},
		Authorizations: []string{srv.URL + "/authz"},
		Finalize:       srv.URL + "/finalize",
	}
	respond("/directory", func() any {
		return acme.Directory{NewNonce: srv.URL + "/nonce", NewOrder: srv.URL + "/new-order"}
	})
	respond("/nonce", func() any { return nil })
	respond("/new-order", func() any {
		orders++
		attempted = false
		return order
	})
	respond("/finalize", func() any {
		finalizations++
		return order
	})
	respond("/challenge", func() any {
		attempted = true
		return acme.Challenge{Status: acme.StatusProcessing}
	})
	respond("/authz", func() any {
		authz := acme.Authorization{Status: acme.StatusPending, Identifier: identifier}
		for _, typ := range types {
			authz.Challenges = append(authz.Challenges, acme.Challenge{
				Type: typ, URL: srv.URL + "/challenge", Status: acme.StatusPending, Token: "dG9rZW4",
			})
		}
		if attempted {
			authz.Status = acme.StatusInvalid
			authz.Challenges[0].Error = &acme.Problem{Type: acme.ProblemTypeUnauthorized, Detail: "wrong response"}
		}
		return authz
	})

	client := Client{
		Client:           &acme.Client{Directory: srv.URL + "/directory"},
		ChallengeSolvers: make(map[string]Solver),
	}
	for _, typ := range types {
		client.ChallengeSolvers[typ] = nopSolver{}
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	account := acme.Account{Status: acme.StatusValid, Location: srv.URL + "/account", PrivateKey: key}

	_, err = client.ObtainCertificateForSANs(t.Context(), account, key, []string{identifier.Value})
	var problem acme.Problem
	if !errors.As(err, &problem) || problem.Type != acme.ProblemTypeUnauthorized {
		t.Errorf("expected the problem of the failed challenge, got: %v", err)
	}
	if orders != 3 {
		t.Errorf("expected 3 orders, got %d", orders)
	}
	if finalizations != 0 {
		t.Error("tried to finalize the order although its authorization failed")
	}
}
