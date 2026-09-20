// SPDX-License-Identifier: Apache-2.0

package dynresolve

import (
	"fmt"
	"strings"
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

func TestValidateServiceEntry_TooManyRecords(t *testing.T) {
	records := make([]string, maxRecordsPerService+1)
	for i := range records {
		records[i] = "10.0." + strings.Repeat("0", 0) + fmt.Sprintf("%d.%d", i/256, i%256)
	}
	_, err := validateServiceEntry("svc.local", serviceEntry{Type: "A", Records: records, TTL: 5})
	if err == nil {
		t.Errorf("expected error for %d records (max %d)", len(records), maxRecordsPerService)
	}
}

func TestValidateServiceEntry_TTLExceedsMax(t *testing.T) {
	_, err := validateServiceEntry("svc.local", serviceEntry{Type: "A", Records: []string{"10.0.0.1"}, TTL: 4294967295})
	if err == nil {
		t.Error("expected error for TTL exceeding maximum")
	}
}

func TestValidateServiceEntry_TTLAtMax(t *testing.T) {
	rs, err := validateServiceEntry("svc.local", serviceEntry{Type: "A", Records: []string{"10.0.0.1"}, TTL: maxTTL})
	if err != nil {
		t.Fatalf("expected TTL at max to be accepted: %v", err)
	}
	if rs.TTL != maxTTL {
		t.Errorf("expected TTL %d, got %d", maxTTL, rs.TTL)
	}
}

func TestValidateTTL_Zero(t *testing.T) {
	if err := validateTTL(0); err != nil {
		t.Errorf("expected TTL 0 to be accepted (plugin default), got %v", err)
	}
}

func TestValidateTTL_MaxAccepted(t *testing.T) {
	if err := validateTTL(maxTTL); err != nil {
		t.Errorf("expected TTL %d (max) to be accepted, got %v", maxTTL, err)
	}
}

func TestValidateTTL_ExceedsMax(t *testing.T) {
	if err := validateTTL(maxTTL + 1); err == nil {
		t.Error("expected error for TTL exceeding maximum by 1")
	}
}

func TestValidateTTL_MaxUint32Rejected(t *testing.T) {
	if err := validateTTL(4294967295); err == nil {
		t.Error("expected error for TTL 4294967295 (math.MaxUint32)")
	}
}

func TestValidateServiceName_Valid(t *testing.T) {
	valid := []string{"valkey", "web-server", "svc01", "a", "my-app-v2"}
	for _, name := range valid {
		if err := validateServiceName(name); err != nil {
			t.Errorf("validateServiceName(%q) = %v, want nil", name, err)
		}
	}
}

func TestValidateServiceName_Invalid(t *testing.T) {
	invalid := []struct {
		name string
		desc string
	}{
		{"", "empty"},
		{"-bad", "leading hyphen"},
		{"bad-", "trailing hyphen"},
		{"bad_name", "underscore"},
		{"bad name", "space"},
		{strings.Repeat("a", 64), "label too long (64)"},
		{"good." + strings.Repeat("a", 64), "second label too long"},
	}
	for _, tc := range invalid {
		t.Run(tc.desc, func(t *testing.T) {
			if err := validateServiceName(tc.name); err == nil {
				t.Errorf("validateServiceName(%q) = nil, want error (%s)", tc.name, tc.desc)
			}
		})
	}
}

func TestValidateServiceName_MaxLength(t *testing.T) {
	// 253 characters is the max FQDN length.
	long := strings.Repeat("a", 63) + "." + strings.Repeat("b", 63) + "." + strings.Repeat("c", 63) + "." + strings.Repeat("d", 61)
	if len(long) != 253 {
		t.Fatalf("expected length 253, got %d", len(long))
	}
	if err := validateServiceName(long); err != nil {
		t.Errorf("expected 253-char name to be valid: %v", err)
	}

	tooLong := long + "e"
	if err := validateServiceName(tooLong); err == nil {
		t.Error("expected 254-char name to be rejected")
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
