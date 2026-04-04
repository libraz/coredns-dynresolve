// SPDX-License-Identifier: Apache-2.0

package dynresolve

import (
	"fmt"
	"sync"
	"testing"

	"github.com/miekg/dns"
)

func TestStateStore_GetEmpty(t *testing.T) {
	s := NewStateStore()
	_, ok := s.Get("nonexistent.")
	if ok {
		t.Error("expected not found on empty store")
	}
}

func TestStateStore_PutAndGet(t *testing.T) {
	s := NewStateStore()
	rs := RecordSet{Type: dns.TypeA, Records: []string{"10.0.0.1"}, TTL: 5}
	s.Put("svc.local.", rs)

	got, ok := s.Get("svc.local.")
	if !ok {
		t.Fatal("expected to find entry")
	}
	if got.Records[0] != "10.0.0.1" {
		t.Errorf("expected 10.0.0.1, got %s", got.Records[0])
	}
	if got.TTL != 5 {
		t.Errorf("expected TTL 5, got %d", got.TTL)
	}
}

func TestStateStore_GetAll_DeepCopy(t *testing.T) {
	s := NewStateStore()
	s.Put("svc.local.", RecordSet{Type: dns.TypeA, Records: []string{"10.0.0.1"}, TTL: 5})

	all := s.GetAll()

	// Modify the returned map.
	all["svc.local."] = RecordSet{Type: dns.TypeA, Records: []string{"10.0.0.99"}, TTL: 99}
	all["new.local."] = RecordSet{Type: dns.TypeA, Records: []string{"10.0.0.2"}, TTL: 5}

	// Original should be unchanged.
	got, ok := s.Get("svc.local.")
	if !ok {
		t.Fatal("expected entry to exist")
	}
	if got.Records[0] != "10.0.0.1" {
		t.Errorf("store was mutated via GetAll: got %s", got.Records[0])
	}
	_, ok = s.Get("new.local.")
	if ok {
		t.Error("store was mutated via GetAll: new entry appeared")
	}
}

func TestStateStore_Delete(t *testing.T) {
	s := NewStateStore()
	s.Put("svc.local.", RecordSet{Type: dns.TypeA, Records: []string{"10.0.0.1"}, TTL: 5})

	ok := s.Delete("svc.local.")
	if !ok {
		t.Error("expected Delete to return true for existing entry")
	}
	_, found := s.Get("svc.local.")
	if found {
		t.Error("expected entry to be deleted")
	}
}

func TestStateStore_DeleteNonexistent(t *testing.T) {
	s := NewStateStore()
	ok := s.Delete("nonexistent.")
	if ok {
		t.Error("expected Delete to return false for nonexistent entry")
	}
}

func TestStateStore_ReplaceAll(t *testing.T) {
	s := NewStateStore()
	s.Put("old.local.", RecordSet{Type: dns.TypeA, Records: []string{"10.0.0.1"}, TTL: 5})

	newServices := map[string]RecordSet{
		"new1.local.": {Type: dns.TypeA, Records: []string{"10.0.0.2"}, TTL: 5},
		"new2.local.": {Type: dns.TypeA, Records: []string{"10.0.0.3"}, TTL: 5},
	}
	s.ReplaceAll(newServices)

	_, ok := s.Get("old.local.")
	if ok {
		t.Error("expected old entry to be gone after ReplaceAll")
	}
	_, ok = s.Get("new1.local.")
	if !ok {
		t.Error("expected new1 to exist after ReplaceAll")
	}
	_, ok = s.Get("new2.local.")
	if !ok {
		t.Error("expected new2 to exist after ReplaceAll")
	}
}

func TestStateStore_ReplaceAll_DeepCopy(t *testing.T) {
	s := NewStateStore()
	input := map[string]RecordSet{
		"svc.local.": {Type: dns.TypeA, Records: []string{"10.0.0.1"}, TTL: 5},
	}
	s.ReplaceAll(input)

	// Mutate the input map after ReplaceAll.
	input["svc.local."] = RecordSet{Type: dns.TypeA, Records: []string{"10.0.0.99"}, TTL: 99}
	input["new.local."] = RecordSet{Type: dns.TypeA, Records: []string{"10.0.0.2"}, TTL: 5}

	// Store should be unchanged.
	got, ok := s.Get("svc.local.")
	if !ok {
		t.Fatal("expected entry to exist")
	}
	if got.Records[0] != "10.0.0.1" {
		t.Errorf("store was mutated via input map: got %s", got.Records[0])
	}
	if got.TTL != 5 {
		t.Errorf("store TTL was mutated: got %d", got.TTL)
	}
	_, ok = s.Get("new.local.")
	if ok {
		t.Error("store was mutated via input map: new entry appeared")
	}
}

func TestStateStore_AddRecords_NewService(t *testing.T) {
	s := NewStateStore()
	rs, err := s.AddRecords("svc.local.", []string{"10.0.0.1"}, 5)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(rs.Records) != 1 || rs.Records[0] != "10.0.0.1" {
		t.Errorf("expected [10.0.0.1], got %v", rs.Records)
	}
	if rs.TTL != 5 {
		t.Errorf("expected TTL 5, got %d", rs.TTL)
	}
}

func TestStateStore_AddRecords_Append(t *testing.T) {
	s := NewStateStore()
	s.Put("svc.local.", RecordSet{Type: dns.TypeA, Records: []string{"10.0.0.1"}, TTL: 5})
	rs, err := s.AddRecords("svc.local.", []string{"10.0.0.2"}, 0)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(rs.Records) != 2 {
		t.Fatalf("expected 2 records, got %d", len(rs.Records))
	}
}

func TestStateStore_AddRecords_NoDuplicate(t *testing.T) {
	s := NewStateStore()
	s.Put("svc.local.", RecordSet{Type: dns.TypeA, Records: []string{"10.0.0.1"}, TTL: 5})
	rs, err := s.AddRecords("svc.local.", []string{"10.0.0.1", "10.0.0.2"}, 0)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(rs.Records) != 2 {
		t.Errorf("expected 2 records (no dup), got %d: %v", len(rs.Records), rs.Records)
	}
}

func TestStateStore_AddRecords_ExceedsLimit(t *testing.T) {
	s := NewStateStore()
	// Fill to the limit.
	records := make([]string, maxRecordsPerService)
	for i := range records {
		records[i] = fmt.Sprintf("10.0.%d.%d", i/256, i%256)
	}
	s.Put("svc.local.", RecordSet{Type: dns.TypeA, Records: records, TTL: 5})

	// Adding one more should fail.
	_, err := s.AddRecords("svc.local.", []string{"10.1.0.1"}, 0)
	if err == nil {
		t.Fatal("expected error when exceeding record limit")
	}

	// Verify original records are unchanged.
	rs, ok := s.Get("svc.local.")
	if !ok {
		t.Fatal("expected service to still exist")
	}
	if len(rs.Records) != maxRecordsPerService {
		t.Errorf("expected %d records unchanged, got %d", maxRecordsPerService, len(rs.Records))
	}
}

func TestStateStore_RemoveRecords_Partial(t *testing.T) {
	s := NewStateStore()
	s.Put("svc.local.", RecordSet{Type: dns.TypeA, Records: []string{"10.0.0.1", "10.0.0.2", "10.0.0.3"}, TTL: 5})
	rs, found, deleted := s.RemoveRecords("svc.local.", []string{"10.0.0.2"})
	if !found {
		t.Fatal("expected found")
	}
	if deleted {
		t.Fatal("expected not deleted")
	}
	if len(rs.Records) != 2 {
		t.Errorf("expected 2 records, got %d", len(rs.Records))
	}
}

func TestStateStore_RemoveRecords_AllRemoved(t *testing.T) {
	s := NewStateStore()
	s.Put("svc.local.", RecordSet{Type: dns.TypeA, Records: []string{"10.0.0.1"}, TTL: 5})
	_, found, deleted := s.RemoveRecords("svc.local.", []string{"10.0.0.1"})
	if !found || !deleted {
		t.Errorf("expected found=true deleted=true, got found=%v deleted=%v", found, deleted)
	}
	_, ok := s.Get("svc.local.")
	if ok {
		t.Error("expected service to be removed")
	}
}

func TestStateStore_RemoveRecords_NotFound(t *testing.T) {
	s := NewStateStore()
	_, found, _ := s.RemoveRecords("nonexistent.", []string{"10.0.0.1"})
	if found {
		t.Error("expected not found")
	}
}

func TestStateStore_ConcurrentAccess(_ *testing.T) {
	s := NewStateStore()

	var wg sync.WaitGroup

	// Writers.
	for i := range 5 {
		wg.Go(func() {
			for range 100 {
				s.Put("svc.local.", RecordSet{Type: dns.TypeA, Records: []string{"10.0.0.1"}, TTL: uint32(i)})
			}
		})
	}

	// Readers.
	for range 5 {
		wg.Go(func() {
			for range 100 {
				s.Get("svc.local.")
			}
		})
	}

	// GetAll readers.
	for range 3 {
		wg.Go(func() {
			for range 50 {
				s.GetAll()
			}
		})
	}

	// Deleters.
	for range 2 {
		wg.Go(func() {
			for range 50 {
				s.Delete("svc.local.")
			}
		})
	}

	wg.Wait()
}
