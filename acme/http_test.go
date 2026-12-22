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
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"testing"
	"time"
)

func TestBadSignatureAlgorithm(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodHead {
			w.Header().Set(replayNonce, "bm9uY2U")
			return
		}
		w.Header().Set("Content-Type", "application/problem+json")
		w.WriteHeader(http.StatusBadRequest)
		io.WriteString(w, `{"type":"urn:ietf:params:acme:error:badSignatureAlgorithm","algorithms":["ES384","ML-DSA-44"]}`)
	}))
	defer server.Close()
	client := Client{dir: Directory{NewNonce: server.URL, NewAccount: server.URL}}
	_, err := client.GetAccount(t.Context(), Account{PrivateKey: testKey})
	var problem Problem
	if !errors.As(err, &problem) || problem.Type != ProblemTypeBadSignatureAlgorithm ||
		!slices.Equal(problem.Algorithms, []string{"ES384", "ML-DSA-44"}) {
		t.Fatalf("missing CA algorithm list in %+v (%v)", problem, err)
	}
}

func TestExtractLinks(t *testing.T) {
	// Original test code by Isaac (https://github.com/eggsampler/acme)

	linkTests := []struct {
		Name         string
		LinkHeaders  []string
		WantedLink   string
		ExpectedURLs []string
	}{
		{
			Name:         "no links",
			WantedLink:   "fail",
			ExpectedURLs: nil,
		},
		{Name: "joined links",
			LinkHeaders:  []string{`<https://url/path>; rel="next", <http://url/path?query>; rel="up"`},
			WantedLink:   "up",
			ExpectedURLs: []string{"http://url/path?query"},
		},
		{
			Name:         "separate links",
			LinkHeaders:  []string{`<https://url/path>; rel="next"`, `<http://url/path?query>; rel="up"`},
			WantedLink:   "up",
			ExpectedURLs: []string{"http://url/path?query"},
		},
	}
	for _, currentTest := range linkTests {
		linkURLs := extractLinks(&http.Response{Header: http.Header{"Link": currentTest.LinkHeaders}}, currentTest.WantedLink)
		if !reflect.DeepEqual(linkURLs, currentTest.ExpectedURLs) {
			t.Fatalf("%s: links not equal, expected: %s, got: %s", currentTest.Name, currentTest.ExpectedURLs, linkURLs)
		}
	}
}

func TestRetryAfter(t *testing.T) {
	fallback := time.Second * 60

	gmt, _ := time.LoadLocation("GMT")
	currentTime := time.Now().In(gmt)
	retryAfterDateStr := currentTime.Add(time.Second * 456).Format(http.TimeFormat)

	tests := []struct {
		retryHeader string
		expected    time.Duration
	}{{
		retryHeader: "",
		expected:    fallback,
	}, {
		retryHeader: "123",
		expected:    time.Second * 123,
	}, {
		retryHeader: retryAfterDateStr,
		expected:    time.Second * 456,
	}}

	for _, test := range tests {
		h := http.Header{}
		h.Add("retry-after", test.retryHeader)
		resp := http.Response{Header: h}
		got, err := retryAfter(&resp, fallback)
		if err != nil {
			t.Error(err)
			if got != test.expected {
				t.Errorf("Expected %v, got %v", test.expected, got)
			}
		}
	}
}

func TestRetryAfterDoesNotOverflow(t *testing.T) {
	resp := &http.Response{Header: http.Header{"Retry-After": {"9999999999"}}}
	if got, err := retryAfter(resp, 0); err != nil || got < 24*time.Hour {
		t.Errorf("got %v (error: %v), want a long time in the future", got, err)
	}
}
