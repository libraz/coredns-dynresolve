// SPDX-License-Identifier: Apache-2.0

package dynresolve

import (
	"fmt"
	"sync"
)

// StateStore is a thread-safe shared store for DNS service records.
// It implements the Source interface for read access and provides
// write methods for FileSource and APIServer.
type StateStore struct {
	mu       sync.RWMutex
	services map[string]RecordSet
}

// NewStateStore creates a new empty StateStore.
func NewStateStore() *StateStore {
	return &StateStore{
		services: make(map[string]RecordSet),
	}
}

// Get returns the record set for the given FQDN.
// Implements the Source interface.
func (s *StateStore) Get(name string) (RecordSet, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	rs, ok := s.services[name]
	return rs, ok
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

// Put adds or updates a single service entry.
// The name must already be normalized by the caller.
func (s *StateStore) Put(name string, rs RecordSet) {
	s.mu.Lock()
	s.services[name] = rs
	s.mu.Unlock()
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
	s.mu.Unlock()
}
