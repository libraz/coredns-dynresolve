// SPDX-License-Identifier: Apache-2.0

package dynresolve

import (
	"strconv"
	"sync"
	"time"
)

// cacheEntry stores a cached record set with its creation time.
type cacheEntry struct {
	rs      RecordSet
	created time.Time
}

// Cache provides a per-name TTL cache with stale serving support.
// Entries that have expired are still returned as stale, allowing
// callers to use them as a fallback when the source is unavailable.
// Entries older than 10x TTL are evicted by a background goroutine.
// The cache also tracks names that have ever been cached, so that
// fallback IP can be scoped to known names only.
type Cache struct {
	mu       sync.RWMutex
	entries  map[string]cacheEntry
	known    map[string]bool // names ever cached (survives eviction)
	ttl      time.Duration
	stop     chan struct{}
	stopOnce sync.Once
}

// evictAge is the multiplier of TTL after which stale entries are evicted.
const evictAge = 10

// NewCache creates a new cache with the given TTL and starts a background
// eviction goroutine. Call Stop() to release resources.
func NewCache(ttl time.Duration) *Cache {
	c := &Cache{
		entries: make(map[string]cacheEntry),
		known:   make(map[string]bool),
		ttl:     ttl,
		stop:    make(chan struct{}),
	}
	go c.evictLoop()
	return c
}

// Stop terminates the background eviction goroutine.
// Safe to call multiple times (e.g., during CoreDNS config reload).
func (c *Cache) Stop() {
	c.stopOnce.Do(func() { close(c.stop) })
}

// evictLoop periodically removes entries older than evictAge * TTL.
func (c *Cache) evictLoop() {
	interval := max(time.Duration(evictAge)*c.ttl, time.Second)
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-c.stop:
			return
		case <-ticker.C:
			c.evict()
		}
	}
}

// evict removes entries older than evictAge * TTL.
func (c *Cache) evict() {
	maxAge := time.Duration(evictAge) * c.ttl
	c.mu.Lock()
	defer c.mu.Unlock()
	for key, entry := range c.entries {
		if time.Since(entry.created) > maxAge {
			delete(c.entries, key)
		}
	}
}

// Get returns the cached record set for the given name and query type.
// fresh indicates the TTL has not expired; found indicates an entry exists.
func (c *Cache) Get(name string, qtype uint16) (rs RecordSet, fresh bool, found bool) {
	key := cacheKey(name, qtype)

	c.mu.RLock()
	defer c.mu.RUnlock()

	entry, ok := c.entries[key]
	if !ok {
		return RecordSet{}, false, false
	}

	if time.Since(entry.created) < c.ttl {
		return entry.rs, true, true
	}

	return entry.rs, false, true
}

// Set stores a record set in the cache with the current time.
func (c *Cache) Set(name string, qtype uint16, rs RecordSet) {
	key := cacheKey(name, qtype)

	c.mu.Lock()
	c.entries[key] = cacheEntry{rs: rs, created: time.Now()}
	c.known[key] = true
	c.mu.Unlock()
}

// Known reports whether the given name and query type have ever been cached.
// This survives cache eviction and is used to scope fallback IP to names
// that dynresolve has previously resolved.
func (c *Cache) Known(name string, qtype uint16) bool {
	key := cacheKey(name, qtype)

	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.known[key]
}

// cacheKey builds a cache key from the name and query type.
func cacheKey(name string, qtype uint16) string {
	return name + ":" + strconv.FormatUint(uint64(qtype), 10)
}
