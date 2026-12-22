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

package acme

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestDNSPersistChallenge(t *testing.T) {
	const issuer = "authority.example"
	mux := http.NewServeMux()
	srv := httptest.NewServer(mux)
	defer srv.Close()
	mux.HandleFunc("/dir", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"newOrder":%q,"newNonce":%q,"meta":{"issuerDomainNames":["authority.example"],"caaIdentities":["AUTHORITY.EXAMPLE.","other.example"]}}`, srv.URL+"/order", srv.URL+"/nonce")
	})
	mux.HandleFunc("/nonce", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set(replayNonce, "bm9uY2U")
	})
	mux.HandleFunc("/authz", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"identifier":{"type":"dns","value":"www.example.com"},"wildcard":true,"status":"pending","challenges":[{"url":%q,"type":"dns-persist-01","issuerDomainNames":["other.example","authority.example"]}]}`, srv.URL+"/challenge")
	})
	mux.HandleFunc("/challenge", func(w http.ResponseWriter, r *http.Request) {
		var jws struct{ Payload string }
		if err := json.NewDecoder(r.Body).Decode(&jws); err != nil {
			t.Error(err)
		}
		raw, err := base64.RawURLEncoding.DecodeString(jws.Payload)
		if err != nil || string(raw) != `{"ancestorDomain":"example.com"}` {
			t.Errorf("unexpected challenge response %s (%v)", raw, err)
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"type":"dns-persist-01","status":"processing","issuerDomainNames":["other.example","authority.example"]}`)
	})
	client := Client{Directory: srv.URL + "/dir"}
	ctx := t.Context()
	dir, err := client.GetDirectory(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if dir.Meta == nil || !slices.Equal(dir.Meta.IssuerDomainNames, []string{issuer}) {
		t.Fatalf("unexpected directory metadata %+v", dir.Meta)
	}
	account := Account{PrivateKey: testKeyEC, Location: "https://ca.example/acct/123"}
	authz, err := client.GetAuthorization(ctx, account, srv.URL+"/authz")
	if err != nil {
		t.Fatal(err)
	}
	ch := authz.Challenges[0]
	if !ch.Wildcard || ch.KeyAuthorization != "" || len(ch.IssuerDomainNames) != 2 {
		t.Fatalf("unexpected challenge %+v", ch)
	}
	opts := DNSPersist01Options{IssuerDomainName: issuer, AncestorDomain: "example.com", PersistUntil: time.Unix(2000000000, 0)}
	name, value, err := ch.DNSPersist01TXTRecord(account, opts)
	if err != nil {
		t.Fatal(err)
	}
	parentDigest, err := DNSPersist01AccountDigest(account, "example.com")
	if err != nil {
		t.Fatal(err)
	}
	if name != "_validation-persist.example.com" || value != issuer+"; accountdigest="+parentDigest+"; policy=wildcard; persistUntil=2000000000" {
		t.Fatalf("unexpected TXT %s %q", name, value)
	}
	ch.Payload = opts
	result, err := client.InitiateChallenge(ctx, account, ch)
	if err != nil || result.Status != StatusProcessing {
		t.Fatalf("initiating challenge: %+v, %v", result, err)
	}
}

func TestDNSPersistIssuerMetadata(t *testing.T) {
	var legacy authorizationResponse
	err := json.Unmarshal([]byte(`{"challenges":[{"issuer-domain-names":["legacy.example"]}]}`), &legacy)
	if err != nil || len(legacy.Challenges) != 1 || !slices.Equal(legacy.Challenges[0].IssuerDomainNames, []string{"legacy.example"}) {
		t.Fatalf("legacy issuer names %+v (%v)", legacy.Challenges, err)
	}
	var dir directoryResponse
	err = json.Unmarshal([]byte(`{"meta":{"issuerDomainNames":"malformed","caaIdentities":[false],"profiles":{"test":"ok"}}}`), &dir)
	if err != nil || dir.Meta == nil || dir.Meta.IssuerDomainNames != nil || dir.Meta.CAAIdentities != nil || dir.Meta.Profiles["test"] != "ok" {
		t.Fatalf("bad directory fields should be unavailable: %+v (%v)", dir.Meta, err)
	}
	meta := *dir.Meta
	const issuer = "ca.example"
	meta.IssuerDomainNames = []string{issuer}
	meta.CAAIdentities = []string{issuer, "second.example"}
	for _, names := range [][]string{
		nil, {}, slices.Repeat([]string{issuer}, 11), {"second.example"}, {issuer, "absent.example"}, {issuer, "CA.example"},
	} {
		ch := Challenge{Type: ChallengeTypeDNSPersist01, IssuerDomainNames: names}
		authz := Authorization{Status: StatusPending, Challenges: []Challenge{ch}}
		if err := authz.fillChallengeFields(Account{}, &meta); err == nil {
			t.Errorf("accepted malformed offer %v", names)
		}
	}
	var authz Authorization
	err = json.Unmarshal([]byte(`{"status":"pending","challenges":[{"type":"dns-persist-01","issuerDomainNames":[0]},{"type":"http-01","token":"test"}]}`), (*authorizationResponse)(&authz))
	if err != nil {
		t.Fatal(err)
	}
	if err := authz.fillChallengeFields(Account{PrivateKey: testKeyEC}, &meta); err != nil || len(authz.Challenges) != 1 || !strings.HasPrefix(authz.Challenges[0].KeyAuthorization, "test.") {
		t.Fatalf("other challenges must remain usable: %+v (%v)", authz, err)
	}
}

func TestDNSPersistRecordScope(t *testing.T) {
	a := Account{PrivateKey: testKey, Location: "https://ca.example/acct/123"}
	ch := Challenge{Identifier: Identifier{Type: "dns", Value: "www.example.co.uk"}, IssuerDomainNames: []string{"ca.example"}}
	ch.SubdomainAuthAllowed = true
	_, value, err := ch.DNSPersist01TXTRecord(a, DNSPersist01Options{IssuerDomainName: "ca.example"})
	if err != nil || !strings.HasSuffix(value, "; policy=wildcard") {
		t.Fatalf("subordinate authorization requires wildcard policy, got %q (%v)", value, err)
	}
	ch.SubdomainAuthAllowed = false
	for _, opts := range []DNSPersist01Options{
		{IssuerDomainName: "other.example"},
		{IssuerDomainName: "ca.example", PersistUntil: time.Unix(-1, 0)},
	} {
		if _, _, err := ch.DNSPersist01TXTRecord(a, opts); err == nil {
			t.Errorf("accepted invalid options %+v", opts)
		}
	}
	for _, ancestor := range []any{nil, "", 1, "co.uk", "uk", "ample.co.uk", "example.co.uk.", "Example.co.uk", "www.example.co.uk"} {
		ch.Payload = map[string]any{"ancestorDomain": ancestor}
		if _, err := ch.dnsPersistPayload(nil); err == nil {
			t.Errorf("accepted invalid ancestor %v", ancestor)
		}
	}

	ch.Identifier.Value = strings.Repeat(strings.Repeat("x", 60)+".", 4) + "com"
	if _, _, err := ch.dnsPersistDomain(""); err == nil {
		t.Error("accepted overlong record owner")
	}
	ch.Identifier = Identifier{Type: "ip", Value: "192.0.2.1"}
	if _, _, err := ch.dnsPersistDomain("example.com"); err == nil {
		t.Error("accepted ancestorDomain for IP")
	}
	ch.Payload = DNSPersist01Options{IssuerDomainName: "ca.example"}
	if raw, err := ch.dnsPersistPayload(nil); err != nil || string(raw) != "{}" {
		t.Fatalf("expected empty IP response, got %s (%v)", raw, err)
	}
}
