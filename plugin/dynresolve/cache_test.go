// SPDX-License-Identifier: Apache-2.0

package dynresolve

import (
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func TestCache_FreshHit(t *testing.T) {
	c := NewCache(100 * time.Millisecond)
	rs := RecordSet{Type: dns.TypeA, Records: []string{"10.0.0.1"}, TTL: 5}
	c.Set("svc.local.", dns.TypeA, rs)

	got, fresh, found := c.Get("svc.local.", dns.TypeA)
	if !found {
		t.Fatal("expected entry to be found")
	}
	if !fresh {
		t.Error("expected entry to be fresh")
	}
	if len(got.Records) != 1 || got.Records[0] != "10.0.0.1" {
		t.Errorf("expected [10.0.0.1], got %v", got.Records)
	}
}

func TestCache_StaleAfterTTL(t *testing.T) {
	c := NewCache(10 * time.Millisecond)
	rs := RecordSet{Type: dns.TypeA, Records: []string{"10.0.0.1"}, TTL: 5}
	c.Set("svc.local.", dns.TypeA, rs)

	time.Sleep(20 * time.Millisecond)

	got, fresh, found := c.Get("svc.local.", dns.TypeA)
	if !found {
		t.Fatal("expected entry to be found (stale)")
	}
	if fresh {
		t.Error("expected entry to be stale")
	}
	if got.Records[0] != "10.0.0.1" {
		t.Errorf("expected stale data 10.0.0.1, got %s", got.Records[0])
	}
}

func TestCache_Miss(t *testing.T) {
	c := NewCache(100 * time.Millisecond)

	_, fresh, found := c.Get("nonexistent.", dns.TypeA)
	if found {
		t.Error("expected entry not to be found")
	}
	if fresh {
		t.Error("expected fresh to be false on miss")
	}
}

func TestCache_SetOverwrites(t *testing.T) {
	c := NewCache(100 * time.Millisecond)

	c.Set("svc.local.", dns.TypeA, RecordSet{Type: dns.TypeA, Records: []string{"10.0.0.1"}, TTL: 5})
	c.Set("svc.local.", dns.TypeA, RecordSet{Type: dns.TypeA, Records: []string{"10.0.0.2"}, TTL: 10})

	got, fresh, found := c.Get("svc.local.", dns.TypeA)
	if !found || !fresh {
		t.Fatal("expected fresh entry")
	}
	if got.Records[0] != "10.0.0.2" {
		t.Errorf("expected 10.0.0.2 after overwrite, got %s", got.Records[0])
	}
	if got.TTL != 10 {
		t.Errorf("expected TTL 10 after overwrite, got %d", got.TTL)
	}
}

func TestCache_ZeroTTL_AlwaysStale(t *testing.T) {
	c := NewCache(0)
	rs := RecordSet{Type: dns.TypeA, Records: []string{"10.0.0.1"}, TTL: 5}
	c.Set("svc.local.", dns.TypeA, rs)

	_, fresh, found := c.Get("svc.local.", dns.TypeA)
	if !found {
		t.Fatal("expected entry to be found")
	}
	if fresh {
		t.Error("expected entry to be stale with zero TTL")
	}
}

func TestCache_DifferentQTypes(t *testing.T) {
	c := NewCache(100 * time.Millisecond)

	c.Set("svc.local.", dns.TypeA, RecordSet{Type: dns.TypeA, Records: []string{"10.0.0.1"}, TTL: 5})

	// Query for AAAA should miss.
	_, _, found := c.Get("svc.local.", dns.TypeAAAA)
	if found {
		t.Error("expected miss for different query type")
	}

	// Query for A should hit.
	_, _, found = c.Get("svc.local.", dns.TypeA)
	if !found {
		t.Error("expected hit for matching query type")
	}
}

func TestCache_ConcurrentReadWrite(_ *testing.T) {
	c := NewCache(100 * time.Millisecond)

	var wg sync.WaitGroup

	// Writers.
	for i := range 5 {
		wg.Go(func() {
			for range 100 {
				c.Set("svc.local.", dns.TypeA, RecordSet{
					Type:    dns.TypeA,
					Records: []string{"10.0.0.1"},
					TTL:     uint32(i),
				})
			}
		})
	}

	// Readers.
	for range 5 {
		wg.Go(func() {
			for range 100 {
				c.Get("svc.local.", dns.TypeA)
			}
		})
	}

	wg.Wait()
}

func TestCache_EvictsOldEntries(t *testing.T) {
	// Use a very short TTL so eviction runs quickly.
	c := NewCache(10 * time.Millisecond)
	defer c.Stop()

	c.Set("evict-me.", dns.TypeA, RecordSet{Type: dns.TypeA, Records: []string{"10.0.0.1"}, TTL: 5})

	// Entry should exist initially.
	_, _, found := c.Get("evict-me.", dns.TypeA)
	if !found {
		t.Fatal("expected entry to exist before eviction")
	}

	// Wait for eviction (evictAge=10 * 10ms = 100ms, interval capped at 1s, so wait for ticker + evict).
	// The evict loop runs every max(10*ttl, 1s) = 1s. To test faster, call evict() directly.
	time.Sleep(150 * time.Millisecond) // Let entries age past 10*TTL
	c.evict()                          // Trigger eviction manually

	_, _, found = c.Get("evict-me.", dns.TypeA)
	if found {
		t.Error("expected entry to be evicted after 10x TTL")
	}
}

func TestCache_Stop(_ *testing.T) {
	c := NewCache(100 * time.Millisecond)
	// Should not panic on double stop.
	c.Stop()
	c.Stop()
}

func TestCache_Known_NeverCached(t *testing.T) {
	c := NewCache(100 * time.Millisecond)
	defer c.Stop()

	if c.Known("never-seen.", dns.TypeA) {
		t.Error("expected Known to return false for never-cached name")
	}
}

func TestCache_Known_AfterSet(t *testing.T) {
	c := NewCache(100 * time.Millisecond)
	defer c.Stop()

	c.Set("svc.local.", dns.TypeA, RecordSet{Type: dns.TypeA, Records: []string{"10.0.0.1"}, TTL: 5})

	if !c.Known("svc.local.", dns.TypeA) {
		t.Error("expected Known to return true after Set")
	}
	// Different qtype should not be known.
	if c.Known("svc.local.", dns.TypeAAAA) {
		t.Error("expected Known to return false for different qtype")
	}
}

func TestCache_Known_SurvivesEviction(t *testing.T) {
	c := NewCache(1 * time.Millisecond)
	defer c.Stop()

	c.Set("ephemeral.", dns.TypeA, RecordSet{Type: dns.TypeA, Records: []string{"10.0.0.1"}, TTL: 5})

	// Wait for entry to become stale and evict it.
	time.Sleep(15 * time.Millisecond)
	c.evict()

	// Entry should be evicted from cache.
	_, _, found := c.Get("ephemeral.", dns.TypeA)
	if found {
		t.Error("expected cache entry to be evicted")
	}

	// But Known should still return true.
	if !c.Known("ephemeral.", dns.TypeA) {
		t.Error("expected Known to survive eviction")
	}
}

func TestCacheKey(t *testing.T) {
	k1 := cacheKey("svc.local.", dns.TypeA)
	k2 := cacheKey("svc.local.", dns.TypeAAAA)
	if k1 == k2 {
		t.Error("expected different cache keys for different query types")
	}

	k3 := cacheKey("other.local.", dns.TypeA)
	if k1 == k3 {
		t.Error("expected different cache keys for different names")
	}
}
