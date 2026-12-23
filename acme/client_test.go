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
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const testDirectoryJSON = `{"newNonce":"https://ca.test/nonce","newOrder":"https://ca.test/order"}`

func serveTestDirectory(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "application/json")
	_, _ = io.WriteString(w, testDirectoryJSON)
}

func TestUnresponsiveDirectoryDoesNotBlockOthers(t *testing.T) {
	requested, release := make(chan struct{}), make(chan struct{})
	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(requested)
		<-release
		serveTestDirectory(w)
	}))
	defer slow.Close()
	fast := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		serveTestDirectory(w)
	}))
	defer fast.Close()

	slowResult := make(chan error, 1)
	go func() {
		c := Client{Directory: slow.URL}
		_, err := c.GetDirectory(t.Context())
		slowResult <- err
	}()
	<-requested

	// a client of another CA can go ahead
	fastResult := make(chan error, 1)
	go func() {
		c := Client{Directory: fast.URL}
		_, err := c.GetDirectory(t.Context())
		fastResult <- err
	}()
	select {
	case err := <-fastResult:
		if err != nil {
			t.Error(err)
		}
	case <-time.After(5 * time.Second):
		t.Error("blocked by the directory request to another CA")
	}

	// a client of the same CA waits for the result, but honors its context
	waitResult := make(chan error, 1)
	go func() {
		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Millisecond)
		defer cancel()
		c := Client{Directory: slow.URL}
		_, err := c.GetDirectory(ctx)
		waitResult <- err
	}()
	select {
	case err := <-waitResult:
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("expected deadline error, got %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Error("context was not honored")
	}

	close(release)
	if err := <-slowResult; err != nil {
		t.Error(err)
	}
}

func TestDirectoryIsRequestedOnce(t *testing.T) {
	var requests atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		serveTestDirectory(w)
	}))
	defer srv.Close()

	var wg sync.WaitGroup
	for range 20 {
		wg.Go(func() {
			c := Client{Directory: srv.URL}
			dir, err := c.GetDirectory(t.Context())
			if err != nil || dir.NewOrder == "" {
				t.Errorf("unexpected result %+v (%v)", dir, err)
			}
		})
	}
	wg.Wait()
	if n := requests.Load(); n != 1 {
		t.Errorf("directory was requested %d times", n)
	}
}

func TestIncompleteDirectoryIsNotKept(t *testing.T) {
	var requests atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if requests.Add(1) == 1 {
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"newNonce":"https://ca.test/nonce"}`)
			return
		}
		serveTestDirectory(w)
	}))
	defer srv.Close()

	c := Client{Directory: srv.URL}
	if _, err := c.GetDirectory(t.Context()); err == nil {
		t.Error("expected error for incomplete directory")
	}
	if dir, err := c.GetDirectory(t.Context()); err != nil || dir.NewOrder == "" {
		t.Errorf("unexpected result after recovery %+v (%v)", dir, err)
	}
}
