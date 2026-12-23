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
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestVerifyAccount(t *testing.T) {
	for _, tc := range []struct {
		name, response string
		wantErr        bool
	}{
		{"valid", `{"status":"valid"}`, false},
		{"missing status", `{}`, true},
		{"deactivated", `{"status":"deactivated"}`, true},
		{"redirect", "", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const path = "/acct/1%2F2?tenant=a%2Bb"
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method == http.MethodHead && r.RequestURI == "/nonce" {
					w.Header().Set(replayNonce, "bm9uY2U")
					return
				}
				if r.Method != http.MethodPost || r.RequestURI != path {
					t.Errorf("unexpected request %s %s", r.Method, r.RequestURI)
					http.NotFound(w, r)
					return
				}
				var jws struct {
					Protected, Signature string
					Payload              *string
				}
				if err := json.NewDecoder(r.Body).Decode(&jws); err != nil || jws.Payload == nil || *jws.Payload != "" {
					t.Errorf("expected POST-as-GET with empty payload, got %+v (%v)", jws, err)
				}
				raw, err := base64.RawURLEncoding.DecodeString(jws.Protected)
				var header struct{ URL, Kid string }
				location := "https://" + r.Host + path
				if err != nil || json.Unmarshal(raw, &header) != nil || header.Kid != location || header.URL != location {
					t.Errorf("unexpected protected header %s", raw)
				}
				sig, err := base64.RawURLEncoding.DecodeString(jws.Signature)
				digest := sha256.Sum256([]byte(jws.Protected + "."))
				if err != nil || rsa.VerifyPKCS1v15(&testKey.PublicKey, crypto.SHA256, digest[:], sig) != nil {
					t.Error("invalid account signature")
				}
				if tc.response == "" {
					http.Redirect(w, r, "/other", http.StatusTemporaryRedirect)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				_, _ = io.WriteString(w, tc.response)
			}))
			defer srv.Close()
			c := Client{HTTPClient: srv.Client(), dir: Directory{NewNonce: srv.URL + "/nonce"}}
			account := Account{Location: srv.URL + path, PrivateKey: testKey, Status: StatusValid}
			if err := c.VerifyAccount(t.Context(), account); (err != nil) != tc.wantErr {
				t.Errorf("VerifyAccount() error = %v, wantErr %v", err, tc.wantErr)
			}
			if c.HTTPClient.CheckRedirect != nil {
				t.Error("VerifyAccount changed the client's redirect policy")
			}
		})
	}
}

func TestUpdateAccountKeepsLocation(t *testing.T) {
	for _, tc := range []struct{ name, header, want string }{
		{"no Location header", "", "/acct/1"},
		{"new Location header", "/acct/2", "/acct/2"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set(replayNonce, "bm9uY2U")
				if r.Method == http.MethodHead {
					return
				}
				if tc.header != "" {
					w.Header().Set("Location", "http://"+r.Host+tc.header)
				}
				w.Header().Set("Content-Type", "application/json")
				_, _ = io.WriteString(w, `{"status":"valid","contact":["mailto:new@example.com"]}`)
			}))
			defer srv.Close()
			c := Client{dir: Directory{NewNonce: srv.URL + "/nonce"}}
			account, err := c.UpdateAccount(t.Context(), Account{
				Contact:    []string{"mailto:new@example.com"},
				Location:   srv.URL + "/acct/1",
				PrivateKey: testKey,
			})
			if err != nil {
				t.Fatal(err)
			}
			if want := srv.URL + tc.want; account.Location != want {
				t.Errorf("got account URL %q, want %q", account.Location, want)
			}
		})
	}
}

func TestValidAccountURL(t *testing.T) {
	for _, raw := range []string{
		"", "/acct/1", "http://ca.test/acct/1", "https:///acct/1", "https://user@ca.test/acct/1",
		"https://ca.test/a b", "https://ca.test/ü", "https://ca.test/acct#1", "https://ca.test/acct?id=%zz",
	} {
		if validAccountURL(raw) {
			t.Errorf("accepted invalid account URL %q", raw)
		}
	}
}
