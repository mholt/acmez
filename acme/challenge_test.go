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

import "testing"

func TestChallenge_DNSAccount01TXTRecordName(t *testing.T) {
	tests := []struct {
		name       string
		account    Account
		identifier Identifier
		expected   string
	}{
		{
			name:       "standard account location",
			account:    Account{Location: "https://acme-v02.api.letsencrypt.org/acme/acct/12345"},
			identifier: Identifier{Type: "dns", Value: "example.com"},
			expected:   "_lvrajhh53e27yh7f._acme-challenge.example.com",
		},
		{
			name:       "different account location",
			account:    Account{Location: "https://example.com/acme/account/67890"},
			identifier: Identifier{Type: "dns", Value: "test.example.org"},
			expected:   "_pbvtvcg2uxbmkni3._acme-challenge.test.example.org",
		},
		{
			name:       "empty account location",
			account:    Account{Location: ""},
			identifier: Identifier{Type: "dns", Value: "sub.domain.net"},
			expected:   "_4oymiquy7qobjgx3._acme-challenge.sub.domain.net",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			c := Challenge{
				Identifier: test.identifier,
			}
			got := c.DNSAccount01TXTRecordName(test.account)
			if got != test.expected {
				t.Errorf("DNSAccount01TXTRecordName() = %q, want %q", got, test.expected)
			}
		})
	}
}

func TestChallenge_DNSPersist01TXTRecordName(t *testing.T) {
	tests := []struct {
		name       string
		identifier Identifier
		expected   string
	}{
		{
			name:       "apex domain",
			identifier: Identifier{Type: "dns", Value: "example.com"},
			expected:   "_validation-persist.example.com",
		},
		{
			name:       "subdomain",
			identifier: Identifier{Type: "dns", Value: "sub.example.com"},
			expected:   "_validation-persist.sub.example.com",
		},
		{
			name:       "IPv4 identifier",
			identifier: Identifier{Type: "ip", Value: "192.0.2.1"},
			expected:   "_ip-validation-persist.1.2.0.192.in-addr.arpa",
		},
		{
			name:       "IPv6 identifier",
			identifier: Identifier{Type: "ip", Value: "2001:db8::1"},
			expected:   "_ip-validation-persist.1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa",
		},
		{
			name:       "invalid IP identifier",
			identifier: Identifier{Type: "ip", Value: "not-an-ip"},
			expected:   "",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			c := Challenge{Identifier: test.identifier}
			got := c.DNSPersist01TXTRecordName()
			if got != test.expected {
				t.Errorf("DNSPersist01TXTRecordName() = %q, want %q", got, test.expected)
			}
		})
	}
}

func TestChallenge_DNSPersist01TXTRecordValue(t *testing.T) {
	account := Account{Location: "https://acme-v02.api.letsencrypt.org/acme/acct/12345"}

	tests := []struct {
		name     string
		issuer   string
		wildcard bool
		expected string
	}{
		{
			name:     "without wildcard",
			issuer:   "letsencrypt.org",
			wildcard: false,
			expected: "letsencrypt.org; accounturi=https://acme-v02.api.letsencrypt.org/acme/acct/12345",
		},
		{
			name:     "with wildcard",
			issuer:   "letsencrypt.org",
			wildcard: true,
			expected: "letsencrypt.org; accounturi=https://acme-v02.api.letsencrypt.org/acme/acct/12345; policy=wildcard",
		},
		{
			name:     "different issuer",
			issuer:   "ca.example.net",
			wildcard: false,
			expected: "ca.example.net; accounturi=https://acme-v02.api.letsencrypt.org/acme/acct/12345",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			c := Challenge{
				Identifier: Identifier{Type: "dns", Value: "example.com"},
			}
			got := c.DNSPersist01TXTRecordValue(account, test.issuer, test.wildcard)
			if got != test.expected {
				t.Errorf("DNSPersist01TXTRecordValue() = %q, want %q", got, test.expected)
			}
		})
	}
}

func TestChallenge_DNSPersist01TXTRecord(t *testing.T) {
	account := Account{
		Location:   "https://ca.example/acct/123",
		PrivateKey: &customTestSigner{pub: rfc7638ExampleRSAPublicKey(t)},
	}

	tests := []struct {
		name       string
		identifier Identifier
		issuer     string
		wildcard   bool
		cWildcard  bool
		omitDomain bool
		expected   string
	}{
		{
			name:       "draft-04 section 13.1/13.2 example.com",
			identifier: Identifier{Type: "dns", Value: "example.com"},
			issuer:     "authority.example",
			wildcard:   false,
			expected:   "authority.example; accountdigest=sha-256/5SQm7n6tPh2-PlLbCKGnViTXX5z19SCN4cPGQHSk-kw",
		},
		{
			name:       "draft-04 section 13.4 with policy=wildcard",
			identifier: Identifier{Type: "dns", Value: "example.com"},
			issuer:     "authority.example",
			wildcard:   true,
			expected:   "authority.example; accountdigest=sha-256/5SQm7n6tPh2-PlLbCKGnViTXX5z19SCN4cPGQHSk-kw; policy=wildcard",
		},
		{
			name:       "draft-04 with c.Wildcard set from authorization",
			identifier: Identifier{Type: "dns", Value: "example.com"},
			issuer:     "authority.example",
			cWildcard:  true,
			expected:   "authority.example; accountdigest=sha-256/5SQm7n6tPh2-PlLbCKGnViTXX5z19SCN4cPGQHSk-kw; policy=wildcard",
		},
		{
			name:       "draft-04 section 13.2 A-label uppercase and trailing dot",
			identifier: Identifier{Type: "dns", Value: "XN--FA-HIA.example."},
			issuer:     "authority.example",
			wildcard:   false,
			expected:   "authority.example; accountdigest=sha-256/dc3zyKBvsc9_vyWQoZSyM4fgcN0d7jnr61730r7ekAw",
		},
		{
			name:       "draft-04 section 13.2 domain-omitted opt-out (*)",
			identifier: Identifier{Type: "dns", Value: "example.com"},
			omitDomain: true,
			issuer:     "authority.example",
			wildcard:   false,
			expected:   "authority.example; accountdigest=sha-256/NpDnSwUthQK8zCgFdefYxAdAVPnygMLbs9US6oO-5ug",
		},
		{
			name:       "draft-04 section 7.3 IPv4 192.0.2.1",
			identifier: Identifier{Type: "ip", Value: "192.0.2.1"},
			issuer:     "authority.example",
			wildcard:   true, // ignored for IP identifiers
			expected:   "authority.example; accountdigest=sha-256/CnwSwHOHJbE-X_FSkydPTw6dGMovluSdRsY3_tmA-0E",
		},
		{
			name:       "draft-04 section 7.3 IPv6 2001:db8::1",
			identifier: Identifier{Type: "ip", Value: "2001:db8::1"},
			issuer:     "authority.example",
			wildcard:   false,
			expected:   "authority.example; accountdigest=sha-256/9RLd7iwi0v30KV01dsPwGvSBucGEYgsJhDNCxk8Nb9g",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			c := Challenge{Identifier: test.identifier, Wildcard: test.cWildcard, IssuerDomainNames: []string{test.issuer}}
			_, got, err := c.DNSPersist01TXTRecord(account, DNSPersist01Options{
				IssuerDomainName: test.issuer, Wildcard: test.wildcard, OmitDomain: test.omitDomain,
			})
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got != test.expected {
				t.Errorf("DNSPersist01TXTRecord() = %q, want %q", got, test.expected)
			}
		})
	}

	// Verify invalid issuer, domain, or account inputs are rejected.
	c := Challenge{Identifier: Identifier{Type: "dns", Value: "example.com"}}
	for _, badIssuer := range []string{
		"",
		"ca.example; policy=wildcard",
		"CA.example",
		"ca.example.",
		"ca..example",
		"ca.example\x00",
		"ca_example.com",
		"-ca.example",
		"ca-.example",
		"ca/example.com",
	} {
		c.IssuerDomainNames = []string{badIssuer}
		if _, _, err := c.DNSPersist01TXTRecord(account, DNSPersist01Options{IssuerDomainName: badIssuer}); err == nil {
			t.Errorf("expected error for invalid issuerDomainName %q, got nil", badIssuer)
		}
	}
	longLabel := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" // 64 octets
	for _, badDomain := range []string{
		"",
		".",
		"*.",
		"*.example.com",
		"sub.*.example.com",
		".example.com",
		"example..com",
		"example.com..",
		"faß.example", "xn--.example", "a/b", "x\x00.example", "xn--a.example", "ab;c",
		longLabel + ".example.com",
	} {
		if _, err := DNSPersist01AccountDigest(account, badDomain); err == nil {
			t.Errorf("expected error for invalid domain %q, got nil", badDomain)
		}
	}
	if _, err := DNSPersist01AccountDigest(Account{PrivateKey: account.PrivateKey}, "example.com"); err == nil {
		t.Error("expected error for missing account location, got nil")
	}
	if _, err := DNSPersist01AccountDigest(Account{Location: account.Location}, "example.com"); err == nil {
		t.Error("expected error for missing account private key, got nil")
	}
}
