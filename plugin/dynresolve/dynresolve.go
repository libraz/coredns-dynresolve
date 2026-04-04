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
			func() {
				defer func() { recover() }() //nolint:errcheck
				m := new(dns.Msg)
				m.SetRcode(r, dns.RcodeServerFailure)
				w.WriteMsg(m) //nolint:errcheck
			}()
			rcode = dns.RcodeServerFailure
			err = fmt.Errorf("internal panic: %v", rec)
		}
	}()

	state := request.Request{W: w, Req: r}

	// Only handle A record queries.
	if state.QType() != dns.TypeA {
		return plugin.NextOrFailure(d.Name(), d.Next, ctx, w, r)
	}

	qname := state.Name()

	// 1. Check cache for fresh hit.
	if rs, fresh, found := d.cache.Get(qname, dns.TypeA); found && fresh {
		return d.writeResponse(w, r, rs, state)
	}

	// 2. Query source.
	if rs, ok := d.source.Get(qname); ok {
		d.cache.Set(qname, dns.TypeA, rs)
		return d.writeResponse(w, r, rs, state)
	}

	// 3. Fallback: stale cache.
	if rs, _, found := d.cache.Get(qname, dns.TypeA); found {
		log.Warningf("serving stale cache for %s", qname)
		return d.writeResponse(w, r, rs, state)
	}

	// 4. Fallback: configured fallback IP (only for names previously resolved by this plugin).
	if d.fallbackIP != nil && d.cache.Known(qname, dns.TypeA) {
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
