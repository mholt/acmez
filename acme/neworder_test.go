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
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
	"time"
)

func TestNewOrderDoesNotModifyCallerMemory(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set(replayNonce, "bm9uY2U")
		if r.Method == http.MethodHead {
			return
		}
		w.Header().Set("Content-Type", "application/json")
		// Boulder and Pebble sort the identifiers
		_, _ = io.WriteString(w, `{
			"status": "pending",
			"identifiers": [{"type": "dns", "value": "a.example"}, {"type": "dns", "value": "b.example"}],
			"notBefore": "2026-02-02T00:00:00Z",
			"notAfter": "2026-03-03T00:00:00Z"
		}`)
	}))
	defer srv.Close()

	notBefore := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	notAfter := notBefore.AddDate(0, 1, 0)
	wantBefore, wantAfter := notBefore, notAfter
	identifiers := []Identifier{{Type: "dns", Value: "b.example"}, {Type: "dns", Value: "a.example"}}
	wantIdentifiers := slices.Clone(identifiers)

	c := Client{dir: Directory{NewNonce: srv.URL + "/nonce", NewOrder: srv.URL + "/new-order"}}
	order, err := c.NewOrder(t.Context(), Account{PrivateKey: testKey, Location: srv.URL + "/acct"},
		Order{Identifiers: identifiers, NotBefore: &notBefore, NotAfter: &notAfter})
	if err != nil {
		t.Fatal(err)
	}
	if order.Identifiers[0].Value != "a.example" || order.NotBefore.Equal(wantBefore) || order.NotAfter.Equal(wantAfter) {
		t.Errorf("response is not reflected in the returned order: %+v", order)
	}
	if !slices.Equal(identifiers, wantIdentifiers) {
		t.Errorf("identifiers of the caller were changed to %v", identifiers)
	}
	if !notBefore.Equal(wantBefore) || !notAfter.Equal(wantAfter) {
		t.Errorf("times of the caller were changed to %s and %s", notBefore, notAfter)
	}
}
