// Copyright 2020 Matthew Holt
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

package acme

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// Exercise both representations in a single order. The optional chain must
// not delay delivery of either the preferred chain or an ordinary alternate.
func TestCertificatePropertiesAndAlternates(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:   big.NewInt(1),
		DNSNames:       []string{"example.com"},
		AuthorityKeyId: []byte{1, 2, 3},
		NotBefore:      time.Now(),
		NotAfter:       time.Now().Add(90 * 24 * time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	chain := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	// Trust anchor ID 66252.99999.2 and one group pattern, from Magnolia's experimental CA.
	const props = `-----BEGIN CERTIFICATE PROPERTIES-----
ACYAAAAHhIVMho0fAgABABcAFRSEhUyEhUyGjR+GjR8CAgICAIAAgA==
-----END CERTIFICATE PROPERTIES-----
`
	const landmarkProps = `-----BEGIN CERTIFICATE PROPERTIES-----
ACkAAAAKhIVMho0fAgEBGwABABcAFRSEhUyEhUyGjR+GjR8CAgICAQEbgA==
-----END CERTIFICATE PROPERTIES-----
`
	var polls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			if got := r.Header.Get("Accept"); got != "application/pem-certificate-chain-with-properties, application/pem-certificate-chain" {
				t.Errorf("certificate Accept = %q", got)
			}
		} else if r.Header.Get("Accept") != "" {
			t.Error("certificate Accept leaked to unrelated request")
		}
		switch r.URL.Path {
		case "/nonce":
			w.Header().Set("Replay-Nonce", "bm9uY2U")
			return
		case "/cert":
			w.Header().Add("Link", `<http://`+r.Host+`/alternate>; rel=alternate`)
			w.Header().Add("Link", `<cert/landmark>;rel="acme-optional-alternate"`)
			w.Header().Set("Content-Type", pemChainWithProperties)
			fmt.Fprint(w, props)
		case "/alternate":
			w.Header().Set("Content-Type", pemChain)
		case "/cert/landmark":
			if polls.Add(1) == 1 {
				w.Header().Set("Retry-After", "600")
				w.WriteHeader(http.StatusAccepted)
				return
			}
			w.Header().Set("Content-Type", pemChainWithProperties)
			fmt.Fprint(w, landmarkProps)
		default:
			http.NotFound(w, r)
			return
		}
		w.Write(chain)
	}))
	defer srv.Close()
	ari, requests := ariTestServer(t, func() (time.Time, time.Time) { return time.Now().Add(time.Hour), time.Now().Add(2 * time.Hour) })
	if err := ari.provision(t.Context()); err != nil {
		t.Fatal(err)
	}
	ari.dir.NewNonce = srv.URL + "/nonce"
	account := Account{PrivateKey: key, Location: srv.URL + "/account"}
	chains, err := ari.GetCertificateChain(t.Context(), account, srv.URL+"/cert")
	if err != nil {
		t.Fatal(err)
	}
	if len(chains) != 2 || polls.Load() != 0 || *requests != 2 {
		t.Fatalf("got %d chains, %d optional requests, %d ARI requests", len(chains), polls.Load(), *requests)
	}
	for _, c := range chains {
		if !bytes.Equal(c.ChainPEM, chain) || c.RenewalInfo == nil || c.RenewalInfo.SelectedTime.IsZero() {
			t.Fatal("chain or ARI lost")
		}
	}
	if len(chains[1].TrustAnchorID) != 0 || len(chains[1].OptionalAlternates) != 0 {
		t.Fatal("preferred path metadata leaked into alternate")
	}
	data, err := json.Marshal(chains[0])
	if err != nil {
		t.Fatal(err)
	}
	var saved Certificate
	if err := json.Unmarshal(data, &saved); err != nil {
		t.Fatal(err)
	}
	url := srv.URL + "/cert/landmark"
	if !slices.Equal(saved.OptionalAlternates, []string{url}) ||
		!bytes.Equal(saved.TrustAnchorID, []byte{0x84, 0x85, 0x4c, 0x86, 0x8d, 0x1f, 2}) ||
		len(saved.TrustAnchorGroups) != 1 || len(saved.TrustAnchorGroups[0]) != 20 || len(saved.ChainPEM) != 0 {
		t.Fatalf("unexpected saved metadata: %s", data)
	}
	before := time.Now()
	_, err = ari.GetCertificateChain(t.Context(), account, url)
	var pending *CertificatePendingError
	if !errors.As(err, &pending) || pending.URL != url ||
		pending.RetryAfter.Before(before.Add(600*time.Second)) ||
		pending.RetryAfter.After(time.Now().Add(600*time.Second)) || polls.Load() != 1 {
		t.Fatalf("expected one pending response with Retry-After, got %v", err)
	}
	chains, err = ari.GetCertificateChain(t.Context(), account, url)
	if err != nil || len(chains) != 1 || !bytes.Equal(chains[0].ChainPEM, chain) {
		t.Fatalf("fetching available alternate: %v", err)
	}
	if !bytes.Equal(chains[0].TrustAnchorID, append(bytes.Clone(saved.TrustAnchorID), 1, 1, 27)) {
		t.Fatalf("unexpected landmark trust anchor ID: %x", chains[0].TrustAnchorID)
	}
}

func TestCertificatePropertiesFraming(t *testing.T) {
	leaf := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte{1}})
	for _, tc := range []struct {
		name  string
		data  []byte
		valid bool
	}{
		{"empty list", []byte{0, 0}, true},
		{"unknown property", []byte{0, 5, 0, 99, 0, 1, 7}, true},
		{"missing length", nil, false},
		{"trailing byte", []byte{0, 0, 1}, false},
		{"truncated value", []byte{0, 4, 0, 0, 0, 1}, false},
		{"duplicate", []byte{0, 8, 0, 4, 0, 0, 0, 4, 0, 0}, false},
		{"out of order", []byte{0, 8, 0, 5, 0, 0, 0, 4, 0, 0}, false},
		{"empty ID", []byte{0, 4, 0, 0, 0, 0}, false},
		{"truncated ID", []byte{0, 5, 0, 0, 0, 1, 0x81}, false},
		{"nonminimal ID", []byte{0, 6, 0, 0, 0, 2, 0x80, 1}, false},
		{"empty groups", []byte{0, 6, 0, 1, 0, 2, 0, 0}, false},
		{"truncated pattern", []byte{0, 7, 0, 1, 0, 3, 0, 1, 2}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			props := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE PROPERTIES", Bytes: tc.data})
			c := Certificate{ChainPEM: append(props, leaf...)}
			if err := c.parseProperties(); (err == nil) != tc.valid {
				t.Fatalf("valid=%v, got %v", tc.valid, err)
			}
		})
	}
	for _, raw := range [][]byte{leaf, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE PROPERTIES", Bytes: []byte{0, 0}})} {
		c := Certificate{ChainPEM: raw}
		if err := c.parseProperties(); err == nil {
			t.Error("accepted missing properties or certificate")
		}
	}
}

// Empty lines around PEM blocks and CRLF are harmless.
func TestCertificatePropertiesNewlines(t *testing.T) {
	const props = "-----BEGIN CERTIFICATE PROPERTIES-----\nAAA=\n-----END CERTIFICATE PROPERTIES-----\n"
	cert := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("test")}))
	for _, tc := range []struct{ input, chain string }{
		{props + "\n" + cert + "\n" + cert, cert + "\n" + cert},
		{props + cert + "\n\n", cert + "\n\n"},
		{strings.ReplaceAll(props+"\n"+cert+cert, "\n", "\r\n"), strings.ReplaceAll(cert+cert, "\n", "\r\n")},
	} {
		c := Certificate{ChainPEM: []byte(tc.input)}
		if err := c.parseProperties(); err != nil || string(c.ChainPEM) != tc.chain {
			t.Errorf("%q: got %q (error: %v), want %q", tc.input, c.ChainPEM, err, tc.chain)
		}
	}
}

// The issuer must only be downloaded if the response doesn't have it already.
func TestGetCertificateChainUpLink(t *testing.T) {
	block := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("test")})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Replay-Nonce", "bm9uY2U")
		w.Header().Set("Content-Type", pemChain)
		switch r.URL.Path {
		case "/nonce":
		case "/single":
			w.Header().Set("Link", `<http://`+r.Host+`/issuer>;rel=up`)
			w.Write(block)
		case "/issuer":
			w.Write(block)
		case "/chain":
			w.Header().Set("Link", `<http://`+r.Host+`/missing>;rel=up`)
			w.Write(bytes.Repeat(block, 2))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	client := &Client{Directory: srv.URL, dir: Directory{NewNonce: srv.URL + "/nonce"}}
	account := Account{PrivateKey: key, Location: srv.URL + "/account"}
	for _, path := range []string{"/single", "/chain"} {
		chains, err := client.GetCertificateChain(t.Context(), account, srv.URL+path)
		if err != nil || len(chains) != 1 || !bytes.Equal(chains[0].ChainPEM, bytes.Repeat(block, 2)) {
			t.Errorf("%s: got %d chains (error: %v), want one with 2 certificates", path, len(chains), err)
		}
	}
}
