// SPDX-License-Identifier: Apache-2.0

package dynresolve

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/coredns/coredns/plugin/pkg/dnstest"
	"github.com/coredns/coredns/plugin/test"
	"github.com/miekg/dns"
)

// mockSource implements Source for testing.
type mockSource struct {
	data map[string]RecordSet
}

func (m *mockSource) Get(name string) (RecordSet, bool) {
	rs, ok := m.data[name]
	return rs, ok
}

// panicSource panics on Get for testing panic recovery.
type panicSource struct{}

func (p *panicSource) Get(_ string) (RecordSet, bool) {
	panic("intentional panic for testing")
}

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

func TestServeDNS_FallbackIP(t *testing.T) {
	source := &mockSource{data: map[string]RecordSet{}}
	handler := newTestHandler(source, net.ParseIP("10.0.0.1").To4())

	req := new(dns.Msg)
	req.SetQuestion("missing.local.", dns.TypeA)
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
		t.Fatal("expected A record from fallback")
	}
	if a.A.String() != "10.0.0.1" {
		t.Errorf("expected fallback 10.0.0.1, got %s", a.A.String())
	}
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

	// Should not panic, and should return SERVFAIL.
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

	if code != dns.RcodeServerFailure {
		t.Errorf("expected SERVFAIL (%d), got %d", dns.RcodeServerFailure, code)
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

func TestServeDNS_EmptySource_Fallback(t *testing.T) {
	source := &mockSource{data: map[string]RecordSet{}}
	handler := newTestHandler(source, net.ParseIP("10.0.0.99").To4())

	req := new(dns.Msg)
	req.SetQuestion("anything.local.", dns.TypeA)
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
		t.Fatal("expected A record from fallback")
	}
	if a.A.String() != "10.0.0.99" {
		t.Errorf("expected 10.0.0.99, got %s", a.A.String())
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
