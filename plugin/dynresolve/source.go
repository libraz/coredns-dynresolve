// SPDX-License-Identifier: Apache-2.0

// Package dynresolve implements a CoreDNS plugin that resolves DNS queries
// from state managed via a REST API.
package dynresolve

import (
	"fmt"
	"net"
	"regexp"
	"strings"

	"github.com/miekg/dns"
)

// maxDNSNameLen is the maximum length of a fully qualified domain name.
const maxDNSNameLen = 253

// maxTTL is the largest TTL accepted on write. RFC 2181 section 8 defines the
// TTL as a 31-bit unsigned value; conforming resolvers reinterpret anything
// above this as zero.
const maxTTL = 1<<31 - 1

// dnsLabelRe matches valid DNS label characters (RFC 1123).
var dnsLabelRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?$`)

// Source provides DNS record lookup from an external state.
type Source interface {
	// Get returns the record set for the given FQDN.
	// The bool indicates whether the name was found.
	Get(name string) (RecordSet, bool)

	// Has reports whether the given FQDN currently has records, without
	// copying them. Used on query paths that only need existence.
	Has(name string) bool

	// Known reports whether the given FQDN has ever been registered,
	// including names since deleted. Scopes the fallback IP.
	Known(name string) bool
}

// RecordSet holds DNS records for a single name.
type RecordSet struct {
	Type    uint16   // dns.TypeA only
	Records []string // IPv4 addresses (validated on write)
	TTL     uint32   // DNS TTL in seconds
}

// statePayload represents the JSON format for bulk state operations.
type statePayload struct {
	Zone     string                  `json:"zone,omitempty"`
	Services map[string]serviceEntry `json:"services"`
}

// serviceEntry represents a single service in the JSON payload.
type serviceEntry struct {
	Type    string   `json:"type"`
	Records []string `json:"records"`
	TTL     uint32   `json:"ttl"`
}

// validateServiceEntry validates a single service entry and returns
// a RecordSet with only valid IPv4 records.
func validateServiceEntry(name string, entry serviceEntry) (RecordSet, error) {
	if !strings.EqualFold(entry.Type, "A") {
		return RecordSet{}, fmt.Errorf("unsupported record type %q for %q", entry.Type, name)
	}

	var validRecords []string
	for _, r := range entry.Records {
		ip := net.ParseIP(r)
		if ip == nil || ip.To4() == nil {
			return RecordSet{}, fmt.Errorf("invalid IPv4 address %q for %q", r, name)
		}
		validRecords = append(validRecords, ip.To4().String())
	}

	if len(validRecords) == 0 {
		return RecordSet{}, fmt.Errorf("no valid records for %q", name)
	}

	if len(validRecords) > maxRecordsPerService {
		return RecordSet{}, fmt.Errorf("too many records for %q: %d exceeds maximum %d", name, len(validRecords), maxRecordsPerService)
	}

	if err := validateTTL(entry.TTL); err != nil {
		return RecordSet{}, fmt.Errorf("%w for %q", err, name)
	}

	return RecordSet{
		Type:    dns.TypeA,
		Records: validRecords,
		TTL:     entry.TTL,
	}, nil
}

// validateTTL checks a client-supplied TTL against the protocol ceiling.
// Zero means "use the plugin default" and is accepted.
func validateTTL(ttl uint32) error {
	if ttl > maxTTL {
		return fmt.Errorf("ttl %d exceeds maximum %d", ttl, maxTTL)
	}
	return nil
}

// validateServiceName checks that the name is a valid DNS label (short name)
// or a valid dotted name. Each label must be 1-63 characters, containing only
// lowercase alphanumeric and hyphens. Total FQDN must not exceed 253 characters.
func validateServiceName(name string) error {
	name = strings.ToLower(strings.TrimSpace(name))
	name = strings.TrimSuffix(name, ".")
	if name == "" {
		return fmt.Errorf("service name must not be empty")
	}
	if len(name) > maxDNSNameLen {
		return fmt.Errorf("service name %q exceeds maximum DNS name length (%d)", name, maxDNSNameLen)
	}
	for label := range strings.SplitSeq(name, ".") {
		if len(label) == 0 || len(label) > 63 {
			return fmt.Errorf("DNS label %q must be 1-63 characters", label)
		}
		if !dnsLabelRe.MatchString(label) {
			return fmt.Errorf("DNS label %q contains invalid characters", label)
		}
	}
	return nil
}

// normalizeName converts a name to a lowercase FQDN with trailing dot.
func normalizeName(name string) string {
	name = strings.ToLower(strings.TrimSpace(name))
	if !strings.HasSuffix(name, ".") {
		name += "."
	}
	return name
}
