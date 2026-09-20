// SPDX-License-Identifier: Apache-2.0

package dynresolve

import (
	"fmt"
	"sync"
)

// StateStore is a thread-safe shared store for DNS service records.
// It implements the Source interface for read access and provides
// write methods for the APIServer.
//
// Besides the live service map it keeps a registry of every name ever
// registered. That registry outlives deletion, so the fallback IP can be
// scoped to names this plugin has been responsible for without also covering
// names it has never heard of — a deleted name keeps resolving to the fallback
// rather than disappearing, which is the point of having one.
//
// The registry is therefore not cleared by Delete or RemoveRecords. It is
// bounded instead: see maxKnownNames.
type StateStore struct {
	mu       sync.RWMutex
	services map[string]RecordSet
	known    map[string]bool
}

// NewStateStore creates a new empty StateStore.
func NewStateStore() *StateStore {
	return &StateStore{
		services: make(map[string]RecordSet),
		known:    make(map[string]bool),
	}
}

// Get returns a deep copy of the record set for the given FQDN.
// Implements the Source interface.
func (s *StateStore) Get(name string) (RecordSet, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	rs, ok := s.services[name]
	if !ok {
		return RecordSet{}, false
	}
	records := make([]string, len(rs.Records))
	copy(records, rs.Records)
	return RecordSet{Type: rs.Type, Records: records, TTL: rs.TTL}, true
}

// GetAll returns a deep copy of all services.
func (s *StateStore) GetAll() map[string]RecordSet {
	s.mu.RLock()
	defer s.mu.RUnlock()
	cp := make(map[string]RecordSet, len(s.services))
	for k, v := range s.services {
		records := make([]string, len(v.Records))
		copy(records, v.Records)
		cp[k] = RecordSet{Type: v.Type, Records: records, TTL: v.TTL}
	}
	return cp
}

// maxKnownNames bounds the registry of names ever registered. Reaching it means
// a deployment is cycling through distinct names faster than it retires them;
// the registry is then rebuilt from the live services, which keeps every
// current name eligible for the fallback and drops only already-deleted ones.
const maxKnownNames = 10 * maxServices

// markKnown records a name in the registry, first pruning it back to the live
// set if it has grown past its bound. Callers must hold s.mu for writing.
func (s *StateStore) markKnown(name string) {
	if len(s.known) >= maxKnownNames {
		pruned := make(map[string]bool, len(s.services)+1)
		for k := range s.services {
			pruned[k] = true
		}
		s.known = pruned
		log.Warningf("known-name registry passed %d entries; pruned to the %d live services",
			maxKnownNames, len(s.services))
	}
	s.known[name] = true
}

// Has reports whether a record set exists for the given FQDN, without copying
// it. Implements the Source interface.
func (s *StateStore) Has(name string) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	_, ok := s.services[name]
	return ok
}

// Known reports whether the given FQDN has ever been registered, including
// names since deleted. Implements the Source interface.
func (s *StateStore) Known(name string) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.known[name]
}

// Put adds or updates a single service entry.
// The name must already be normalized by the caller.
// Returns an error if adding a new service would exceed the service limit.
func (s *StateStore) Put(name string, rs RecordSet) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, exists := s.services[name]; !exists && len(s.services) >= maxServices {
		return fmt.Errorf("would exceed maximum %d services (current: %d)", maxServices, len(s.services))
	}
	s.services[name] = rs
	s.markKnown(name)
	return nil
}

// Delete removes a single service entry.
// Returns true if the entry existed.
func (s *StateStore) Delete(name string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, ok := s.services[name]
	if ok {
		delete(s.services, name)
	}
	return ok
}

// AddRecords appends records to an existing service.
// If the service does not exist, it is created.
// Returns the updated RecordSet and an error if the record limit would be exceeded.
func (s *StateStore) AddRecords(name string, records []string, ttl uint32) (RecordSet, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rs, ok := s.services[name]
	if !ok {
		if len(s.services) >= maxServices {
			return RecordSet{}, fmt.Errorf("would exceed maximum %d services (current: %d)", maxServices, len(s.services))
		}
		rs = RecordSet{Type: 1, TTL: ttl} // dns.TypeA = 1
	}
	if ttl != 0 {
		rs.TTL = ttl
	}
	existing := make(map[string]bool, len(rs.Records))
	for _, r := range rs.Records {
		existing[r] = true
	}
	var newRecords []string
	for _, r := range records {
		if !existing[r] {
			newRecords = append(newRecords, r)
			existing[r] = true
		}
	}
	if len(rs.Records)+len(newRecords) > maxRecordsPerService {
		return rs, fmt.Errorf("would exceed maximum %d records per service (current: %d, adding: %d)",
			maxRecordsPerService, len(rs.Records), len(newRecords))
	}
	rs.Records = append(rs.Records, newRecords...)
	s.services[name] = rs
	s.markKnown(name)
	return rs, nil
}

// RemoveRecords removes specific records from a service.
// Returns the updated RecordSet, whether the service was found,
// and whether the service was deleted (no records remaining).
func (s *StateStore) RemoveRecords(name string, records []string) (RecordSet, bool, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rs, ok := s.services[name]
	if !ok {
		return RecordSet{}, false, false
	}
	remove := make(map[string]bool, len(records))
	for _, r := range records {
		remove[r] = true
	}
	filtered := make([]string, 0, len(rs.Records))
	for _, r := range rs.Records {
		if !remove[r] {
			filtered = append(filtered, r)
		}
	}
	if len(filtered) == 0 {
		delete(s.services, name)
		return RecordSet{}, true, true
	}
	rs.Records = filtered
	s.services[name] = rs
	return rs, true, false
}

// ReplaceAll atomically replaces the entire service map.
// The input map is deep-copied to prevent the caller from mutating internal state.
func (s *StateStore) ReplaceAll(services map[string]RecordSet) {
	cp := make(map[string]RecordSet, len(services))
	for k, v := range services {
		recs := make([]string, len(v.Records))
		copy(recs, v.Records)
		cp[k] = RecordSet{Type: v.Type, Records: recs, TTL: v.TTL}
	}
	s.mu.Lock()
	s.services = cp
	for k := range cp {
		s.markKnown(k)
	}
	s.mu.Unlock()
}
