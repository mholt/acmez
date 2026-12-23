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
	"errors"
	"strings"
	"testing"
)

func TestInvalidOrderError(t *testing.T) {
	want := Problem{Type: ProblemTypeRateLimited, Status: 429, Detail: "too many certificates"}
	_, err := nextOrderAction(Order{Status: StatusInvalid, Error: &want})
	var got Problem
	if !errors.As(err, &got) {
		t.Fatalf("error does not wrap a Problem: %v", err)
	}
	if got.Type != want.Type || got.Status != want.Status || got.Detail != want.Detail {
		t.Errorf("got problem %+v, want %+v", got, want)
	}

	// the server might not tell why the order is invalid
	_, err = nextOrderAction(Order{Status: StatusInvalid})
	if err == nil || strings.Contains(err.Error(), "nil") {
		t.Errorf("unexpected error: %v", err)
	}
	if inner := errors.Unwrap(err); inner != nil {
		t.Errorf("wraps an error (%T) although there is no problem", inner)
	}
}
