// SPDX-License-Identifier: Apache-2.0

package dynresolve

import (
	"context"
	"fmt"
	"net"
	"runtime/debug"

	"github.com/coredns/coredns/plugin"
	"github.com/coredns/coredns/request"
	"github.com/miekg/dns"
)

// DynResolve is a CoreDNS plugin that resolves DNS queries
// from an external state file managed by an external controller.
type DynResolve struct {
	Next       plugin.Handler
	source     Source
	cache      *Cache
	fallbackIP net.IP
	ttl        uint32
	zone       string // server block zone, FQDN with trailing dot
}

// Name implements the plugin.Handler interface.
func (d *DynResolve) Name() string { return pluginName }

// ServeDNS implements the plugin.Handler interface.
// It resolves A record queries from the external state, with a fallback
// chain of: fresh state -> stale cache -> fallback IP -> next plugin.
func (d *DynResolve) ServeDNS(ctx context.Context, w dns.ResponseWriter, r *dns.Msg) (rcode int, err error) {
	// Panic recovery to protect CoreDNS stability.
	defer func() {
		if rec := recover(); rec != nil {
			log.Errorf("recovered panic in ServeDNS: %v\n%s", rec, debug.Stack())
			written := false
			func() {
				defer func() { recover() }() //nolint:errcheck
				m := new(dns.Msg)
				m.SetRcode(r, dns.RcodeServerFailure)
				written = w.WriteMsg(m) == nil
			}()
			// plugin.ClientWrite reads SERVFAIL as "no reply was written" and makes
			// the server layer send its own, so report success once the SERVFAIL is
			// already on the wire — otherwise the client receives two responses.
			rcode = dns.RcodeServerFailure
			if written {
				rcode = dns.RcodeSuccess
			}
			err = fmt.Errorf("internal panic: %v", rec)
		}
	}()

	state := request.Request{W: w, Req: r}

	qname := state.Name()

	// Only A records are stored. A name the plugin owns must answer NODATA for
	// other types rather than defer: the next plugin has no knowledge of this
	// name and would answer NXDOMAIN, or SERVFAIL when no plugin follows.
	if qtype := state.QType(); qtype != dns.TypeA && qtype != dns.TypeANY {
		if d.owns(qname) {
			return d.writeNoData(w, r)
		}
		return plugin.NextOrFailure(d.Name(), d.Next, ctx, w, r)
	}

	// 1. Check cache for fresh hit.
	if rs, fresh, found := d.cache.Get(qname, dns.TypeA); found && fresh {
		return d.writeResponse(w, r, rs, state)
	}

	// 2. Query source.
	if rs, ok := d.source.Get(qname); ok {
		d.cache.Set(qname, dns.TypeA, rs)
		return d.writeResponse(w, r, rs, state)
	}

	// 3. Fallback: stale cache. A concurrent request may have refreshed the
	// entry since step 1, so only warn when it is genuinely stale.
	if rs, fresh, found := d.cache.Get(qname, dns.TypeA); found {
		if !fresh {
			log.Warningf("serving stale cache for %s", qname)
		}
		return d.writeResponse(w, r, rs, state)
	}

	// 4. Fallback: configured fallback IP (only for names ever registered here).
	if d.fallbackIP != nil && d.source.Known(qname) {
		log.Warningf("serving fallback IP for %s", qname)
		rs := RecordSet{
			Type:    dns.TypeA,
			Records: []string{d.fallbackIP.String()},
			TTL:     d.ttl,
		}
		return d.writeResponse(w, r, rs, state)
	}

	// 5. Pass to next plugin.
	return plugin.NextOrFailure(d.Name(), d.Next, ctx, w, r)
}

// writeResponse constructs and writes a DNS A record response.
func (d *DynResolve) writeResponse(w dns.ResponseWriter, r *dns.Msg, rs RecordSet, state request.Request) (int, error) {
	m := new(dns.Msg)
	m.SetReply(r)
	m.Authoritative = true

	ttl := rs.TTL
	if ttl == 0 {
		ttl = d.ttl
	}

	m.Answer = buildA(state.QName(), ttl, rs.Records)

	if err := w.WriteMsg(m); err != nil {
		return dns.RcodeServerFailure, fmt.Errorf("failed to write response: %w", err)
	}

	return dns.RcodeSuccess, nil
}

// owns reports whether the plugin would answer an A query for the name. Types
// it holds no records for must then answer NODATA rather than defer, so that
// A and non-A queries agree on whether the name exists.
func (d *DynResolve) owns(qname string) bool {
	if d.source.Has(qname) {
		return true
	}
	if _, _, found := d.cache.Get(qname, dns.TypeA); found {
		return true
	}
	return d.fallbackIP != nil && d.source.Known(qname)
}

// writeNoData answers NOERROR with an empty answer section, for a name the
// plugin owns that has no record of the requested type.
func (d *DynResolve) writeNoData(w dns.ResponseWriter, r *dns.Msg) (int, error) {
	m := new(dns.Msg)
	m.SetReply(r)
	m.Authoritative = true
	if soa := d.soa(); soa != nil {
		m.Ns = []dns.RR{soa}
	}

	if err := w.WriteMsg(m); err != nil {
		return dns.RcodeServerFailure, fmt.Errorf("failed to write response: %w", err)
	}

	return dns.RcodeSuccess, nil
}

// soa synthesizes the zone's SOA so that a NODATA reply carries the MINIMUM
// field resolvers need to negative-cache it (RFC 2308). The plugin stores no
// zone apex data, so the record is derived from the server block's zone and
// the configured TTL; the serial is fixed because nothing here is transferred.
// Returns nil when the plugin was configured without a zone.
func (d *DynResolve) soa() dns.RR {
	if d.zone == "" {
		return nil
	}
	return &dns.SOA{
		Hdr: dns.RR_Header{
			Name:   d.zone,
			Rrtype: dns.TypeSOA,
			Class:  dns.ClassINET,
			Ttl:    d.ttl,
		},
		Ns:      "ns." + d.zone,
		Mbox:    "hostmaster." + d.zone,
		Serial:  1,
		Refresh: 7200,
		Retry:   1800,
		Expire:  86400,
		Minttl:  d.ttl,
	}
}

// buildA constructs A record RRs from the given IP addresses.
func buildA(name string, ttl uint32, ips []string) []dns.RR {
	answers := make([]dns.RR, 0, len(ips))
	for _, ip := range ips {
		parsed := net.ParseIP(ip)
		if parsed == nil {
			continue
		}
		ipv4 := parsed.To4()
		if ipv4 == nil {
			continue
		}
		answers = append(answers, &dns.A{
			Hdr: dns.RR_Header{
				Name:   name,
				Rrtype: dns.TypeA,
				Class:  dns.ClassINET,
				Ttl:    ttl,
			},
			A: ipv4,
		})
	}
	return answers
}
