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

package acme

import (
	"crypto/fips140"
	"crypto/mldsa"
	"encoding/base64"
	"encoding/json"
	"testing"
)

func TestMLDSAJWS(t *testing.T) {
	if fips140.Version() == "v1.0.0" {
		t.Skip("ML-DSA is unavailable in the v1.0.0 module")
	}
	for _, tc := range []struct {
		params mldsa.Parameters
		alg    string
	}{
		{mldsa.MLDSA44(), "ML-DSA-44"},
		{mldsa.MLDSA65(), "ML-DSA-65"},
		{mldsa.MLDSA87(), "ML-DSA-87"},
	} {
		t.Run(tc.alg, func(t *testing.T) {
			key, err := mldsa.NewPrivateKey(tc.params, make([]byte, mldsa.PrivateKeySize))
			if err != nil {
				t.Fatal(err)
			}
			signer := opaqueSigner{Signer: key}
			b64 := base64.RawURLEncoding
			wantJWK := `{"alg":"` + tc.alg + `","kty":"AKP","pub":"` + b64.EncodeToString(key.PublicKey().Bytes()) + `"}`
			if tc.params == mldsa.MLDSA44() {
				// The kid in RFC 9964 Appendix A is the JWK thumbprint
				// for ML-DSA-44 with the all-zero seed.
				account := Account{PrivateKey: signer}
				if got, err := account.Thumbprint(); err != nil || got != "T4xl70S7MT6Zeq6r9V9fPJGVn76wfnXJ21-gyo0Gu6o" {
					t.Fatalf("unexpected RFC 9964 thumbprint %q (%v)", got, err)
				}
			}

			for _, kid := range []keyID{noKeyID, "https://ca.example/acct/1"} {
				// A POST-as-GET signs the trailing period even with an empty payload.
				raw, err := jwsEncodeJSON(nil, signer, kid, "nonce", "https://ca.example/resource")
				if err != nil {
					t.Fatal(err)
				}
				var jws struct{ Protected, Payload, Signature string }
				if err := json.Unmarshal(raw, &jws); err != nil {
					t.Fatal(err)
				}
				header, err := b64.DecodeString(jws.Protected)
				if err != nil {
					t.Fatal(err)
				}
				var h struct {
					Alg string
					KID keyID
					JWK json.RawMessage
				}
				if err := json.Unmarshal(header, &h); err != nil {
					t.Fatal(err)
				}
				if h.Alg != tc.alg || h.KID != kid || jws.Payload != "" {
					t.Fatalf("unexpected alg %q, kid %q, payload %q", h.Alg, h.KID, jws.Payload)
				}
				if kid == noKeyID && string(h.JWK) != wantJWK || kid != noKeyID && h.JWK != nil {
					t.Fatalf("unexpected JWK for kid %q", kid)
				}
				sig, err := b64.DecodeString(jws.Signature)
				if err != nil {
					t.Fatal(err)
				}
				if err := mldsa.Verify(key.PublicKey(), []byte(jws.Protected+"."), sig, nil); err != nil {
					t.Fatal(err)
				}
			}

			raw, err := jwsEncodeEAB(signer.Public(), make([]byte, 32), "eab-key", "https://ca.example/new-account")
			if err != nil {
				t.Fatal(err)
			}
			var eab struct{ Payload string }
			if err := json.Unmarshal(raw, &eab); err != nil {
				t.Fatal(err)
			}
			if eab.Payload != b64.EncodeToString([]byte(wantJWK)) {
				t.Fatal("external account binding must contain the same public AKP key")
			}
		})
	}
}
