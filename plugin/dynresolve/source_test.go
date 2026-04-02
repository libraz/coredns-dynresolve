// SPDX-License-Identifier: Apache-2.0

package dynresolve

import (
	"testing"

	"github.com/miekg/dns"
)

func TestValidateServiceEntry_Valid(t *testing.T) {
	rs, err := validateServiceEntry("svc.local", serviceEntry{Type: "A", Records: []string{"10.0.0.1"}, TTL: 5})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if rs.Type != dns.TypeA {
		t.Errorf("expected TypeA, got %d", rs.Type)
	}
	if len(rs.Records) != 1 || rs.Records[0] != "10.0.0.1" {
		t.Errorf("expected [10.0.0.1], got %v", rs.Records)
	}
}

func TestValidateServiceEntry_MultipleRecords(t *testing.T) {
	rs, err := validateServiceEntry("svc.local", serviceEntry{Type: "A", Records: []string{"10.0.0.1", "10.0.0.2"}, TTL: 5})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(rs.Records) != 2 {
		t.Errorf("expected 2 records, got %d", len(rs.Records))
	}
}

func TestValidateServiceEntry_UnsupportedType(t *testing.T) {
	types := []string{"AAAA", "CNAME", "MX", "TXT", ""}
	for _, typ := range types {
		_, err := validateServiceEntry("svc.local", serviceEntry{Type: typ, Records: []string{"10.0.0.1"}, TTL: 5})
		if err == nil {
			t.Errorf("type %q: expected error", typ)
		}
	}
}

func TestValidateServiceEntry_InvalidIP(t *testing.T) {
	_, err := validateServiceEntry("svc.local", serviceEntry{Type: "A", Records: []string{"not-an-ip"}, TTL: 5})
	if err == nil {
		t.Error("expected error for invalid IP")
	}
}

func TestValidateServiceEntry_IPv6Rejected(t *testing.T) {
	_, err := validateServiceEntry("svc.local", serviceEntry{Type: "A", Records: []string{"::1"}, TTL: 5})
	if err == nil {
		t.Error("expected error for IPv6 address")
	}
}

func TestValidateServiceEntry_EmptyRecords(t *testing.T) {
	_, err := validateServiceEntry("svc.local", serviceEntry{Type: "A", Records: []string{}, TTL: 5})
	if err == nil {
		t.Error("expected error for empty records")
	}
}

func TestValidateServiceEntry_CaseInsensitiveType(t *testing.T) {
	_, err := validateServiceEntry("svc.local", serviceEntry{Type: "a", Records: []string{"10.0.0.1"}, TTL: 5})
	if err != nil {
		t.Fatalf("expected lowercase 'a' to be accepted: %v", err)
	}
}

func TestNormalizeName(t *testing.T) {
	tests := []struct {
		input    string
		expected string
	}{
		{"foo.local", "foo.local."},
		{"foo.local.", "foo.local."},
		{"FOO.LOCAL", "foo.local."},
		{"  foo.local  ", "foo.local."},
		{"Foo.Bar.Baz", "foo.bar.baz."},
	}
	for _, tc := range tests {
		got := normalizeName(tc.input)
		if got != tc.expected {
			t.Errorf("normalizeName(%q) = %q, want %q", tc.input, got, tc.expected)
		}
	}
}
