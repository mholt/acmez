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
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/asn1"
	"net"
	"testing"
	"time"

	"github.com/mholt/acmez/v3/acme"
)

func TestTLSALPN01ChallengeCert(t *testing.T) {
	challenge := acme.Challenge{
		Identifier:       acme.Identifier{Type: "dns", Value: "example.com"},
		KeyAuthorization: "token.thumbprint",
	}
	cert, err := TLSALPN01ChallengeCert(challenge)
	if err != nil {
		t.Fatal(err)
	}
	if pub, ok := cert.Leaf.PublicKey.(*ecdsa.PublicKey); !ok || pub.Curve != elliptic.P384() {
		t.Fatal("expected an ECDSA P-384 challenge key")
	}
	testChallengeHandshake(t, cert, challenge)
}

func TestTLSALPN01ChallengeCertWithSigner(t *testing.T) {
	challenge := acme.Challenge{
		Identifier:       acme.Identifier{Type: "ip", Value: "192.0.2.1"},
		KeyAuthorization: "token.thumbprint",
	}
	if _, err := TLSALPN01ChallengeCertWithSigner(challenge, nil); err == nil {
		t.Fatal("accepted nil signer")
	}
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	// A remote signer may only expose crypto.Signer, with no way to export the key.
	signer := &struct{ crypto.Signer }{key}
	cert, err := TLSALPN01ChallengeCertWithSigner(challenge, signer)
	if err != nil {
		t.Fatal(err)
	}
	if cert.PrivateKey != signer {
		t.Fatal("expected the supplied signer to handle TLS handshakes")
	}
	if len(cert.Leaf.IPAddresses) != 1 || !cert.Leaf.IPAddresses[0].Equal(net.ParseIP(challenge.Identifier.Value)) || len(cert.Leaf.DNSNames) != 0 {
		t.Fatal("expected just the challenge IP address in the SAN extension")
	}
}

func testChallengeHandshake(t *testing.T, cert *tls.Certificate, challenge acme.Challenge) {
	t.Helper()
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	deadline := time.Now().Add(5 * time.Second)
	a.SetDeadline(deadline)
	b.SetDeadline(deadline)
	protos := []string{ACMETLS1Protocol}
	server := tls.Server(a, &tls.Config{Certificates: []tls.Certificate{*cert}, NextProtos: protos})
	client := tls.Client(b, &tls.Config{
		NextProtos:         protos,
		ServerName:         challenge.Identifier.Value,
		InsecureSkipVerify: true, // Check the self-signed challenge certificate below.
	})
	done := make(chan error, 1)
	go func() { done <- server.Handshake() }()
	if err := client.Handshake(); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	state := client.ConnectionState()
	if state.NegotiatedProtocol != ACMETLS1Protocol || len(state.PeerCertificates) != 1 {
		t.Fatal("expected acme-tls/1 with a single certificate")
	}
	leaf := state.PeerCertificates[0]
	if len(leaf.DNSNames) != 1 || leaf.DNSNames[0] != challenge.Identifier.Value || len(leaf.IPAddresses) != 0 {
		t.Fatal("expected just the challenge DNS name in the SAN extension")
	}
	if err := leaf.CheckSignature(leaf.SignatureAlgorithm, leaf.RawTBSCertificate, leaf.Signature); err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256([]byte(challenge.KeyAuthorization))
	want, err := asn1.Marshal(digest[:])
	if err != nil {
		t.Fatal(err)
	}
	for _, ext := range leaf.Extensions {
		if ext.Id.Equal(idPEACMEIdentifierV1) && ext.Critical && bytes.Equal(ext.Value, want) {
			return
		}
	}
	t.Fatal("missing critical acmeIdentifier extension with key authorization digest")
}
