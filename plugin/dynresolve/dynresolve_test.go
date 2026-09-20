// SPDX-License-Identifier: Apache-2.0

package dynresolve

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/coredns/coredns/plugin"
	"github.com/coredns/coredns/plugin/pkg/dnstest"
	"github.com/coredns/coredns/plugin/test"
	"github.com/miekg/dns"
)

// mockSource implements Source for testing. known simulates the "ever
// registered" set that StateStore tracks separately from live data, so tests
// can model a name being registered and later deleted without relying on
// ServeDNS having queried it first.
type mockSource struct {
	data  map[string]RecordSet
	known map[string]bool
}

func (m *mockSource) Get(name string) (RecordSet, bool) {
	rs, ok := m.data[name]
	return rs, ok
}

func (m *mockSource) Has(name string) bool {
	_, ok := m.data[name]
	return ok
}

func (m *mockSource) Known(name string) bool {
	return m.known[name]
}

// panicSource panics on Get for testing panic recovery.
type panicSource struct{}

func (p *panicSource) Get(_ string) (RecordSet, bool) {
	panic("intentional panic for testing")
}

func (p *panicSource) Has(_ string) bool { return false }

func (p *panicSource) Known(_ string) bool { return false }

func newTestHandler(source Source, fallbackIP net.IP) *DynResolve {
	return &DynResolve{
		Next:       test.NextHandler(dns.RcodeNameError, nil),
		source:     source,
		cache:      NewCache(100 * time.Millisecond),
		fallbackIP: fallbackIP,
		ttl:        5,
	}
}

func TestServeDNS_ARecordSuccess(t *testing.T) {
	source := &mockSource{data: map[string]RecordSet{
		"svc.local.": {Type: dns.TypeA, Records: []string{"10.0.0.1"}, TTL: 5},
	}}
	handler := newTestHandler(source, nil)

	req := new(dns.Msg)
	req.SetQuestion("svc.local.", dns.TypeA)
	rec := dnstest.NewRecorder(&test.ResponseWriter{})

	code, err := handler.ServeDNS(context.TODO(), rec, req)

	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if code != dns.RcodeSuccess {
		t.Errorf("expected rcode %d, got %d", dns.RcodeSuccess, code)
	}
	if rec.Msg == nil {
		t.Fatal("expected response message")
	}
	if len(rec.Msg.Answer) != 1 {
		t.Fatalf("expected 1 answer, got %d", len(rec.Msg.Answer))
	}

	a, ok := rec.Msg.Answer[0].(*dns.A)
	if !ok {
		t.Fatal("expected A record in answer")
	}
	if a.A.String() != "10.0.0.1" {
		t.Errorf("expected 10.0.0.1, got %s", a.A.String())
	}
	if a.Hdr.Ttl != 5 {
		t.Errorf("expected TTL 5, got %d", a.Hdr.Ttl)
	}
}

func TestServeDNS_MultipleARecords(t *testing.T) {
	source := &mockSource{data: map[string]RecordSet{
		"multi.local.": {Type: dns.TypeA, Records: []string{"10.0.0.1", "10.0.0.2", "10.0.0.3"}, TTL: 5},
	}}
	handler := newTestHandler(source, nil)

	req := new(dns.Msg)
	req.SetQuestion("multi.local.", dns.TypeA)
	rec := dnstest.NewRecorder(&test.ResponseWriter{})

	code, err := handler.ServeDNS(context.TODO(), rec, req)

	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if code != dns.RcodeSuccess {
		t.Errorf("expected rcode %d, got %d", dns.RcodeSuccess, code)
	}
	if len(rec.Msg.Answer) != 3 {
		t.Fatalf("expected 3 answers, got %d", len(rec.Msg.Answer))
	}

	expectedIPs := []string{"10.0.0.1", "10.0.0.2", "10.0.0.3"}
	for i, rr := range rec.Msg.Answer {
		a, ok := rr.(*dns.A)
		if !ok {
			t.Fatalf("answer[%d]: expected A record", i)
		}
		if a.A.String() != expectedIPs[i] {
			t.Errorf("answer[%d]: expected %s, got %s", i, expectedIPs[i], a.A.String())
		}
	}
}

func TestServeDNS_NonAQuery_NextPlugin(t *testing.T) {
	source := &mockSource{data: map[string]RecordSet{}}
	handler := newTestHandler(source, nil)

	qtypes := []uint16{dns.TypeAAAA, dns.TypeMX, dns.TypeTXT, dns.TypeCNAME, dns.TypeNS}
	for _, qtype := range qtypes {
		req := new(dns.Msg)
		req.SetQuestion("svc.local.", qtype)
		rec := dnstest.NewRecorder(&test.ResponseWriter{})

		code, _ := handler.ServeDNS(context.TODO(), rec, req)

		if code != dns.RcodeNameError {
			t.Errorf("qtype %d: expected rcode %d (from next handler), got %d", qtype, dns.RcodeNameError, code)
		}
	}
}

// trackingHandler records whether it was invoked, to prove Next was not
// reached when the plugin answers a query itself (e.g. NODATA).
type trackingHandler struct {
	called bool
	rcode  int
}

func (h *trackingHandler) Name() string { return "tracking" }

func (h *trackingHandler) ServeDNS(_ context.Context, w dns.ResponseWriter, r *dns.Msg) (int, error) {
	h.called = true
	m := new(dns.Msg)
	m.SetRcode(r, h.rcode)
	if err := w.WriteMsg(m); err != nil {
		return dns.RcodeServerFailure, err
	}
	return h.rcode, nil
}

func TestServeDNS_NonAQuery_OwnedName_NoData(t *testing.T) {
	source := &mockSource{data: map[string]RecordSet{
		"svc.local.": {Type: dns.TypeA, Records: []string{"10.0.0.1"}, TTL: 5},
	}}

	qtypes := []uint16{dns.TypeAAAA, dns.TypeMX, dns.TypeTXT}
	for _, qtype := range qtypes {
		next := &trackingHandler{rcode: dns.RcodeNameError}
		handler := &DynResolve{
			Next:   next,
			source: source,
			cache:  NewCache(100 * time.Millisecond),
			ttl:    5,
		}

		req := new(dns.Msg)
		req.SetQuestion("svc.local.", qtype)
		rec := dnstest.NewRecorder(&test.ResponseWriter{})

		code, err := handler.ServeDNS(context.TODO(), rec, req)

		if err != nil {
			t.Fatalf("qtype %d: unexpected error: %v", qtype, err)
		}
		if code != dns.RcodeSuccess {
			t.Errorf("qtype %d: expected rcode %d (NOERROR/NODATA), got %d", qtype, dns.RcodeSuccess, code)
		}
		if rec.Msg == nil {
			t.Fatalf("qtype %d: expected response message", qtype)
		}
		if len(rec.Msg.Answer) != 0 {
			t.Errorf("qtype %d: expected 0 answers (NODATA), got %d", qtype, len(rec.Msg.Answer))
		}
		if !rec.Msg.Authoritative {
			t.Errorf("qtype %d: expected Authoritative flag to be true", qtype)
		}
		if next.called {
			t.Errorf("qtype %d: expected Next handler NOT to be reached for an owned name", qtype)
		}
	}
}

func TestServeDNS_ANYQuery_ServedFromARecords(t *testing.T) {
	source := &mockSource{data: map[string]RecordSet{
		"svc.local.": {Type: dns.TypeA, Records: []string{"10.0.0.1", "10.0.0.2"}, TTL: 5},
	}}
	handler := newTestHandler(source, nil)

	req := new(dns.Msg)
	req.SetQuestion("svc.local.", dns.TypeANY)
	rec := dnstest.NewRecorder(&test.ResponseWriter{})

	code, err := handler.ServeDNS(context.TODO(), rec, req)

	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if code != dns.RcodeSuccess {
		t.Errorf("expected rcode %d, got %d", dns.RcodeSuccess, code)
	}
	if len(rec.Msg.Answer) != 2 {
		t.Fatalf("expected 2 answers, got %d", len(rec.Msg.Answer))
	}

	expectedIPs := []string{"10.0.0.1", "10.0.0.2"}
	for i, rr := range rec.Msg.Answer {
		a, ok := rr.(*dns.A)
		if !ok {
			t.Fatalf("answer[%d]: expected A record", i)
		}
		if a.A.String() != expectedIPs[i] {
			t.Errorf("answer[%d]: expected %s, got %s", i, expectedIPs[i], a.A.String())
		}
	}
}

func TestServeDNS_NameNotFound_NextPlugin(t *testing.T) {
	source := &mockSource{data: map[string]RecordSet{}}
	handler := newTestHandler(source, nil)

	req := new(dns.Msg)
	req.SetQuestion("unknown.local.", dns.TypeA)
	rec := dnstest.NewRecorder(&test.ResponseWriter{})

	code, _ := handler.ServeDNS(context.TODO(), rec, req)

	if code != dns.RcodeNameError {
		t.Errorf("expected rcode %d (from next handler), got %d", dns.RcodeNameError, code)
	}
}

func TestServeDNS_FreshCacheHit(t *testing.T) {
	source := &mockSource{data: map[string]RecordSet{}}
	handler := newTestHandler(source, nil)

	// Pre-populate cache.
	handler.cache.Set("cached.local.", dns.TypeA, RecordSet{
		Type: dns.TypeA, Records: []string{"10.0.0.99"}, TTL: 5,
	})

	req := new(dns.Msg)
	req.SetQuestion("cached.local.", dns.TypeA)
	rec := dnstest.NewRecorder(&test.ResponseWriter{})

	code, err := handler.ServeDNS(context.TODO(), rec, req)

	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if code != dns.RcodeSuccess {
		t.Errorf("expected rcode %d, got %d", dns.RcodeSuccess, code)
	}

	a, ok := rec.Msg.Answer[0].(*dns.A)
	if !ok {
		t.Fatal("expected A record")
	}
	if a.A.String() != "10.0.0.99" {
		t.Errorf("expected 10.0.0.99 from cache, got %s", a.A.String())
	}
}

func TestServeDNS_StaleCacheFallback(t *testing.T) {
	source := &mockSource{data: map[string]RecordSet{}}
	handler := &DynResolve{
		Next:   test.NextHandler(dns.RcodeNameError, nil),
		source: source,
		cache:  NewCache(1 * time.Millisecond), // Very short TTL.
		ttl:    5,
	}

	// Pre-populate cache and let it go stale.
	handler.cache.Set("stale.local.", dns.TypeA, RecordSet{
		Type: dns.TypeA, Records: []string{"10.0.0.88"}, TTL: 5,
	})
	time.Sleep(5 * time.Millisecond)

	req := new(dns.Msg)
	req.SetQuestion("stale.local.", dns.TypeA)
	rec := dnstest.NewRecorder(&test.ResponseWriter{})

	code, err := handler.ServeDNS(context.TODO(), rec, req)

	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if code != dns.RcodeSuccess {
		t.Errorf("expected rcode %d, got %d", dns.RcodeSuccess, code)
	}

	a, ok := rec.Msg.Answer[0].(*dns.A)
	if !ok {
		t.Fatal("expected A record from stale cache")
	}
	if a.A.String() != "10.0.0.88" {
		t.Errorf("expected 10.0.0.88 from stale cache, got %s", a.A.String())
	}
}

func TestServeDNS_FallbackIP_UnknownName_NextPlugin(t *testing.T) {
	// Fallback should NOT apply to names never resolved by this plugin.
	source := &mockSource{data: map[string]RecordSet{}}
	handler := newTestHandler(source, net.ParseIP("10.0.0.1").To4())

	req := new(dns.Msg)
	req.SetQuestion("missing.local.", dns.TypeA)
	rec := dnstest.NewRecorder(&test.ResponseWriter{})

	code, _ := handler.ServeDNS(context.TODO(), rec, req)

	if code != dns.RcodeNameError {
		t.Errorf("expected rcode %d (from next handler), got %d", dns.RcodeNameError, code)
	}
}

func TestServeDNS_FallbackIP_KnownName(t *testing.T) {
	// Fallback should apply to names ever registered via the API/store,
	// regardless of whether they were ever DNS-queried before deletion.
	source := &mockSource{
		data: map[string]RecordSet{
			"svc.local.": {Type: dns.TypeA, Records: []string{"10.0.0.50"}, TTL: 5},
		},
		known: map[string]bool{"svc.local.": true},
	}
	handler := &DynResolve{
		Next:       test.NextHandler(dns.RcodeNameError, nil),
		source:     source,
		cache:      NewCache(1 * time.Millisecond),
		fallbackIP: net.ParseIP("10.0.0.1").To4(),
		ttl:        5,
	}

	// First query: populates the cache from the source.
	req := new(dns.Msg)
	req.SetQuestion("svc.local.", dns.TypeA)
	rec := dnstest.NewRecorder(&test.ResponseWriter{})
	handler.ServeDNS(context.TODO(), rec, req)
	assertARecord(t, rec.Msg, "10.0.0.50")

	// Remove from source, wait for cache to go stale and evict.
	source.data = map[string]RecordSet{}
	time.Sleep(15 * time.Millisecond)
	handler.cache.evict()

	// Second query: should get fallback IP (name was registered, though its
	// record is gone and the cache entry evicted).
	req2 := new(dns.Msg)
	req2.SetQuestion("svc.local.", dns.TypeA)
	rec2 := dnstest.NewRecorder(&test.ResponseWriter{})

	code, err := handler.ServeDNS(context.TODO(), rec2, req2)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if code != dns.RcodeSuccess {
		t.Errorf("expected rcode %d, got %d", dns.RcodeSuccess, code)
	}
	assertARecord(t, rec2.Msg, "10.0.0.1")
}

func assertARecord(t *testing.T, msg *dns.Msg, expectedIP string) {
	t.Helper()
	if msg == nil {
		t.Fatal("expected response message")
	}
	if len(msg.Answer) == 0 {
		t.Fatal("expected at least 1 answer")
	}
	a, ok := msg.Answer[0].(*dns.A)
	if !ok {
		t.Fatal("expected A record")
	}
	if a.A.String() != expectedIP {
		t.Errorf("expected %s, got %s", expectedIP, a.A.String())
	}
}

// TestServeDNS_FallbackScope_RegisteredVsUnregistered is the key scenario
// that reproduces the original bug: with fallback configured, registered
// names should get fallback when source is unavailable, but unregistered
// names must always be delegated to the next plugin.
//
// This simulates: dynresolve manages "app.local." via API, but
// "other.local." is managed by a different plugin (e.g. file) in the
// same zone. Without the fix, both would incorrectly get fallback IP.
func TestServeDNS_FallbackScope_RegisteredVsUnregistered(t *testing.T) {
	source := &mockSource{
		data: map[string]RecordSet{
			"app.local.": {Type: dns.TypeA, Records: []string{"10.0.0.50"}, TTL: 5},
		},
		known: map[string]bool{"app.local.": true},
	}
	// Next handler simulates the file plugin returning a real record.
	nextHandler := test.NextHandler(dns.RcodeSuccess, nil)
	handler := &DynResolve{
		Next:       nextHandler,
		source:     source,
		cache:      NewCache(1 * time.Millisecond),
		fallbackIP: net.ParseIP("10.0.0.1").To4(),
		ttl:        5,
	}

	// Step 1: Query registered name → source hit.
	req := new(dns.Msg)
	req.SetQuestion("app.local.", dns.TypeA)
	rec := dnstest.NewRecorder(&test.ResponseWriter{})
	code, _ := handler.ServeDNS(context.TODO(), rec, req)
	if code != dns.RcodeSuccess {
		t.Fatalf("registered name: expected SUCCESS, got %d", code)
	}
	assertARecord(t, rec.Msg, "10.0.0.50")

	// Step 2: Query unregistered name → must go to next plugin, NOT fallback.
	req2 := new(dns.Msg)
	req2.SetQuestion("other.local.", dns.TypeA)
	rec2 := dnstest.NewRecorder(&test.ResponseWriter{})
	code2, _ := handler.ServeDNS(context.TODO(), rec2, req2)
	if code2 != dns.RcodeSuccess {
		t.Fatalf("unregistered name: expected delegation to next plugin (SUCCESS), got %d", code2)
	}
	// Verify the response came from the next handler, not from fallback.
	// The next handler returns a response with no answers (RcodeSuccess but empty).
	if rec2.Msg != nil && len(rec2.Msg.Answer) > 0 {
		a, ok := rec2.Msg.Answer[0].(*dns.A)
		if ok && a.A.String() == "10.0.0.1" {
			t.Error("unregistered name got fallback IP instead of being delegated to next plugin")
		}
	}

	// Step 3: Remove registered name from source, evict cache.
	source.data = map[string]RecordSet{}
	time.Sleep(15 * time.Millisecond)
	handler.cache.evict()

	// Step 4: Query the previously-registered name → should get fallback.
	req3 := new(dns.Msg)
	req3.SetQuestion("app.local.", dns.TypeA)
	rec3 := dnstest.NewRecorder(&test.ResponseWriter{})
	code3, _ := handler.ServeDNS(context.TODO(), rec3, req3)
	if code3 != dns.RcodeSuccess {
		t.Fatalf("known name after eviction: expected SUCCESS (fallback), got %d", code3)
	}
	assertARecord(t, rec3.Msg, "10.0.0.1")

	// Step 5: The unregistered name should STILL go to next plugin.
	req4 := new(dns.Msg)
	req4.SetQuestion("other.local.", dns.TypeA)
	rec4 := dnstest.NewRecorder(&test.ResponseWriter{})
	code4, _ := handler.ServeDNS(context.TODO(), rec4, req4)
	if code4 != dns.RcodeSuccess {
		t.Fatalf("unregistered name (after eviction): expected delegation to next plugin, got %d", code4)
	}
	if rec4.Msg != nil && len(rec4.Msg.Answer) > 0 {
		a, ok := rec4.Msg.Answer[0].(*dns.A)
		if ok && a.A.String() == "10.0.0.1" {
			t.Error("unregistered name still got fallback IP after cache eviction")
		}
	}
}

// TestServeDNS_FallbackPriority verifies the full fallback chain:
// fresh cache > source > stale cache > fallback IP (known only) > next plugin.
func TestServeDNS_FallbackPriority(t *testing.T) {
	source := &mockSource{
		data: map[string]RecordSet{
			"svc.local.": {Type: dns.TypeA, Records: []string{"10.0.0.10"}, TTL: 5},
		},
		known: map[string]bool{"svc.local.": true},
	}
	handler := &DynResolve{
		Next:       test.NextHandler(dns.RcodeNameError, nil),
		source:     source,
		cache:      NewCache(1 * time.Millisecond),
		fallbackIP: net.ParseIP("10.0.0.99").To4(),
		ttl:        5,
	}

	query := func(name string) (int, string) {
		t.Helper()
		req := new(dns.Msg)
		req.SetQuestion(name, dns.TypeA)
		rec := dnstest.NewRecorder(&test.ResponseWriter{})
		code, _ := handler.ServeDNS(context.TODO(), rec, req)
		if rec.Msg != nil && len(rec.Msg.Answer) > 0 {
			if a, ok := rec.Msg.Answer[0].(*dns.A); ok {
				return code, a.A.String()
			}
		}
		return code, ""
	}

	// 1. Source hit → source IP.
	code, ip := query("svc.local.")
	if code != dns.RcodeSuccess || ip != "10.0.0.10" {
		t.Errorf("step 1 (source hit): expected SUCCESS/10.0.0.10, got %d/%s", code, ip)
	}

	// 2. Remove from source, cache is still fresh → cached IP.
	source.data = map[string]RecordSet{}
	code, ip = query("svc.local.")
	if code != dns.RcodeSuccess || ip != "10.0.0.10" {
		t.Errorf("step 2 (fresh cache): expected SUCCESS/10.0.0.10, got %d/%s", code, ip)
	}

	// 3. Wait for cache to go stale → stale cache IP.
	time.Sleep(5 * time.Millisecond)
	code, ip = query("svc.local.")
	if code != dns.RcodeSuccess || ip != "10.0.0.10" {
		t.Errorf("step 3 (stale cache): expected SUCCESS/10.0.0.10, got %d/%s", code, ip)
	}

	// 4. Evict cache → fallback IP (name is known).
	time.Sleep(15 * time.Millisecond)
	handler.cache.evict()
	code, ip = query("svc.local.")
	if code != dns.RcodeSuccess || ip != "10.0.0.99" {
		t.Errorf("step 4 (fallback): expected SUCCESS/10.0.0.99, got %d/%s", code, ip)
	}

	// 5. Unknown name → next plugin (NXDOMAIN).
	code, ip = query("unknown.local.")
	if code != dns.RcodeNameError {
		t.Errorf("step 5 (unknown): expected NXDOMAIN, got %d/%s", code, ip)
	}
}

// TestServeDNS_StaleCachePreferredOverFallback verifies that when both
// stale cache and fallback IP are available, stale cache wins.
func TestServeDNS_StaleCachePreferredOverFallback(t *testing.T) {
	source := &mockSource{data: map[string]RecordSet{
		"svc.local.": {Type: dns.TypeA, Records: []string{"10.0.0.10"}, TTL: 5},
	}}
	handler := &DynResolve{
		Next:       test.NextHandler(dns.RcodeNameError, nil),
		source:     source,
		cache:      NewCache(1 * time.Millisecond),
		fallbackIP: net.ParseIP("10.0.0.99").To4(),
		ttl:        5,
	}

	// Populate cache.
	req := new(dns.Msg)
	req.SetQuestion("svc.local.", dns.TypeA)
	rec := dnstest.NewRecorder(&test.ResponseWriter{})
	handler.ServeDNS(context.TODO(), rec, req)

	// Remove from source, wait for stale.
	source.data = map[string]RecordSet{}
	time.Sleep(5 * time.Millisecond)

	// Should return stale cache (10.0.0.10), not fallback (10.0.0.99).
	req2 := new(dns.Msg)
	req2.SetQuestion("svc.local.", dns.TypeA)
	rec2 := dnstest.NewRecorder(&test.ResponseWriter{})
	handler.ServeDNS(context.TODO(), rec2, req2)
	assertARecord(t, rec2.Msg, "10.0.0.10")
}

func TestServeDNS_NoFallback_NextPlugin(t *testing.T) {
	source := &mockSource{data: map[string]RecordSet{}}
	handler := newTestHandler(source, nil) // No fallback IP.

	req := new(dns.Msg)
	req.SetQuestion("missing.local.", dns.TypeA)
	rec := dnstest.NewRecorder(&test.ResponseWriter{})

	code, _ := handler.ServeDNS(context.TODO(), rec, req)

	// Should fall through to next plugin which returns NXDOMAIN.
	if code != dns.RcodeNameError {
		t.Errorf("expected rcode %d (from next handler), got %d", dns.RcodeNameError, code)
	}
}

func TestServeDNS_PanicRecovery(t *testing.T) {
	handler := &DynResolve{
		Next:   test.NextHandler(dns.RcodeNameError, nil),
		source: &panicSource{},
		cache:  NewCache(100 * time.Millisecond),
		ttl:    5,
	}

	req := new(dns.Msg)
	req.SetQuestion("panic.local.", dns.TypeA)
	rec := dnstest.NewRecorder(&test.ResponseWriter{})

	// Should not panic, and should write a SERVFAIL reply itself.
	var code int
	var err error
	func() {
		defer func() {
			if r := recover(); r != nil {
				t.Fatalf("ServeDNS panicked: %v", r)
			}
		}()
		code, err = handler.ServeDNS(context.TODO(), rec, req)
	}()

	// The SERVFAIL is already on the wire, so the returned rcode must be one
	// plugin.ClientWrite accepts as written. Returning SERVFAIL here would make
	// the server layer send a second response for the same query.
	if code != dns.RcodeSuccess {
		t.Errorf("expected rcode %d (reply already written), got %d", dns.RcodeSuccess, code)
	}
	if !plugin.ClientWrite(code) {
		t.Errorf("rcode %d makes the server layer write a duplicate response", code)
	}
	if err == nil {
		t.Error("expected non-nil error from panic recovery")
	}
	if rec.Msg == nil {
		t.Fatal("expected SERVFAIL response message to be written")
	}
	if rec.Msg.Rcode != dns.RcodeServerFailure {
		t.Errorf("expected response rcode SERVFAIL, got %d", rec.Msg.Rcode)
	}
}

func TestServeDNS_ResponseAuthoritative(t *testing.T) {
	source := &mockSource{data: map[string]RecordSet{
		"svc.local.": {Type: dns.TypeA, Records: []string{"10.0.0.1"}, TTL: 5},
	}}
	handler := newTestHandler(source, nil)

	req := new(dns.Msg)
	req.SetQuestion("svc.local.", dns.TypeA)
	rec := dnstest.NewRecorder(&test.ResponseWriter{})

	handler.ServeDNS(context.TODO(), rec, req)

	if rec.Msg == nil {
		t.Fatal("expected response message")
	}
	if !rec.Msg.Authoritative {
		t.Error("expected Authoritative flag to be true")
	}
}

func TestServeDNS_ResponsePreservesQuestion(t *testing.T) {
	source := &mockSource{data: map[string]RecordSet{
		"svc.local.": {Type: dns.TypeA, Records: []string{"10.0.0.1"}, TTL: 5},
	}}
	handler := newTestHandler(source, nil)

	req := new(dns.Msg)
	req.SetQuestion("svc.local.", dns.TypeA)
	rec := dnstest.NewRecorder(&test.ResponseWriter{})

	handler.ServeDNS(context.TODO(), rec, req)

	if rec.Msg == nil {
		t.Fatal("expected response message")
	}
	if len(rec.Msg.Question) != 1 {
		t.Fatalf("expected 1 question, got %d", len(rec.Msg.Question))
	}
	if rec.Msg.Question[0].Name != "svc.local." {
		t.Errorf("expected question name svc.local., got %s", rec.Msg.Question[0].Name)
	}
}

func TestServeDNS_EmptySource_Fallback_NextPlugin(t *testing.T) {
	// With empty source, unregistered names should pass to next plugin
	// even when fallback is configured.
	source := &mockSource{data: map[string]RecordSet{}}
	handler := newTestHandler(source, net.ParseIP("10.0.0.99").To4())

	req := new(dns.Msg)
	req.SetQuestion("anything.local.", dns.TypeA)
	rec := dnstest.NewRecorder(&test.ResponseWriter{})

	code, _ := handler.ServeDNS(context.TODO(), rec, req)

	if code != dns.RcodeNameError {
		t.Errorf("expected rcode %d (from next handler), got %d", dns.RcodeNameError, code)
	}
}

func TestServeDNS_DefaultTTL(t *testing.T) {
	source := &mockSource{data: map[string]RecordSet{
		"svc.local.": {Type: dns.TypeA, Records: []string{"10.0.0.1"}, TTL: 0},
	}}
	handler := newTestHandler(source, nil)

	req := new(dns.Msg)
	req.SetQuestion("svc.local.", dns.TypeA)
	rec := dnstest.NewRecorder(&test.ResponseWriter{})

	handler.ServeDNS(context.TODO(), rec, req)

	a := rec.Msg.Answer[0].(*dns.A)
	if a.Hdr.Ttl != 5 {
		t.Errorf("expected default TTL 5, got %d", a.Hdr.Ttl)
	}
}

func TestBuildA(t *testing.T) {
	answers := buildA("svc.local.", 10, []string{"10.0.0.1", "10.0.0.2"})

	if len(answers) != 2 {
		t.Fatalf("expected 2 answers, got %d", len(answers))
	}

	for i, rr := range answers {
		a, ok := rr.(*dns.A)
		if !ok {
			t.Fatalf("answer[%d]: expected *dns.A", i)
		}
		if a.Hdr.Name != "svc.local." {
			t.Errorf("answer[%d]: expected name svc.local., got %s", i, a.Hdr.Name)
		}
		if a.Hdr.Ttl != 10 {
			t.Errorf("answer[%d]: expected TTL 10, got %d", i, a.Hdr.Ttl)
		}
		if a.Hdr.Rrtype != dns.TypeA {
			t.Errorf("answer[%d]: expected rrtype %d, got %d", i, dns.TypeA, a.Hdr.Rrtype)
		}
		if a.Hdr.Class != dns.ClassINET {
			t.Errorf("answer[%d]: expected class %d, got %d", i, dns.ClassINET, a.Hdr.Class)
		}
	}
}

func TestBuildA_InvalidIPs(t *testing.T) {
	answers := buildA("svc.local.", 10, []string{"not-an-ip", "10.0.0.1"})
	if len(answers) != 1 {
		t.Fatalf("expected 1 answer (invalid IP skipped), got %d", len(answers))
	}
}

func TestBuildA_Empty(t *testing.T) {
	answers := buildA("svc.local.", 10, []string{})
	if len(answers) != 0 {
		t.Errorf("expected 0 answers, got %d", len(answers))
	}
}

// TestServeDNS_Owns_KnownWithFallback_NonAQuery_NoData verifies the owns()
// predicate: a name absent from the store but ever registered, with a
// fallback IP configured, must answer NODATA for a non-A query rather than
// delegate — so A and non-A queries agree on which names this plugin owns.
func TestServeDNS_Owns_KnownWithFallback_NonAQuery_NoData(t *testing.T) {
	source := &mockSource{
		data:  map[string]RecordSet{},
		known: map[string]bool{"gone.local.": true},
	}
	next := &trackingHandler{rcode: dns.RcodeNameError}
	handler := &DynResolve{
		Next:       next,
		source:     source,
		cache:      NewCache(100 * time.Millisecond),
		fallbackIP: net.ParseIP("10.0.0.1").To4(),
		ttl:        5,
	}

	req := new(dns.Msg)
	req.SetQuestion("gone.local.", dns.TypeAAAA)
	rec := dnstest.NewRecorder(&test.ResponseWriter{})

	code, err := handler.ServeDNS(context.TODO(), rec, req)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if code != dns.RcodeSuccess {
		t.Errorf("expected rcode %d (NOERROR/NODATA), got %d", dns.RcodeSuccess, code)
	}
	if rec.Msg == nil || len(rec.Msg.Answer) != 0 {
		t.Errorf("expected NODATA, got %v", rec.Msg)
	}
	if next.called {
		t.Error("expected Next handler NOT to be reached for a name owned via the fallback scope")
	}
}

// TestServeDNS_NoData_CarriesSOA_WhenZoneConfigured verifies that a NODATA
// reply synthesizes exactly one SOA record in the authority section when the
// plugin is configured with a zone, with Minttl matching the configured TTL.
func TestServeDNS_NoData_CarriesSOA_WhenZoneConfigured(t *testing.T) {
	source := &mockSource{data: map[string]RecordSet{
		"svc.local.": {Type: dns.TypeA, Records: []string{"10.0.0.1"}, TTL: 5},
	}}
	handler := &DynResolve{
		Next:   test.NextHandler(dns.RcodeNameError, nil),
		source: source,
		cache:  NewCache(100 * time.Millisecond),
		ttl:    5,
		zone:   "local.",
	}

	req := new(dns.Msg)
	req.SetQuestion("svc.local.", dns.TypeAAAA)
	rec := dnstest.NewRecorder(&test.ResponseWriter{})
	handler.ServeDNS(context.TODO(), rec, req)

	if rec.Msg == nil {
		t.Fatal("expected response message")
	}
	if len(rec.Msg.Ns) != 1 {
		t.Fatalf("expected exactly 1 record in Ns, got %d", len(rec.Msg.Ns))
	}
	soa, ok := rec.Msg.Ns[0].(*dns.SOA)
	if !ok {
		t.Fatalf("expected SOA record, got %T", rec.Msg.Ns[0])
	}
	if soa.Minttl != handler.ttl {
		t.Errorf("expected SOA Minttl %d, got %d", handler.ttl, soa.Minttl)
	}
}

// TestServeDNS_NoData_NoSOA_WhenZoneEmpty verifies a NODATA reply carries no
// SOA when the plugin was configured without a zone.
func TestServeDNS_NoData_NoSOA_WhenZoneEmpty(t *testing.T) {
	source := &mockSource{data: map[string]RecordSet{
		"svc.local.": {Type: dns.TypeA, Records: []string{"10.0.0.1"}, TTL: 5},
	}}
	handler := newTestHandler(source, nil) // zone left empty

	req := new(dns.Msg)
	req.SetQuestion("svc.local.", dns.TypeAAAA)
	rec := dnstest.NewRecorder(&test.ResponseWriter{})
	handler.ServeDNS(context.TODO(), rec, req)

	if rec.Msg == nil {
		t.Fatal("expected response message")
	}
	if len(rec.Msg.Ns) != 0 {
		t.Errorf("expected no SOA when zone is unconfigured, got %d records in Ns", len(rec.Msg.Ns))
	}
}
