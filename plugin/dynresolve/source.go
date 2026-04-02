// SPDX-License-Identifier: Apache-2.0

// Package dynresolve implements a CoreDNS plugin that resolves DNS queries
// from state managed via a REST API.
package dynresolve

import (
	"fmt"
	"net"
	"strings"

	"github.com/miekg/dns"
)

// Source provides DNS record lookup from an external state.
type Source interface {
	// Get returns the record set for the given FQDN.
	// The bool indicates whether the name was found.
	Get(name string) (RecordSet, bool)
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

	return RecordSet{
		Type:    dns.TypeA,
		Records: validRecords,
		TTL:     entry.TTL,
	}, nil
}

// normalizeName converts a name to a lowercase FQDN with trailing dot.
func normalizeName(name string) string {
	name = strings.ToLower(strings.TrimSpace(name))
	if !strings.HasSuffix(name, ".") {
		name += "."
	}
	return name
}
