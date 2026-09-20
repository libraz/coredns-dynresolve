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

func TestStateStore_Get_DeepCopy(t *testing.T) {
	s := NewStateStore()
	s.Put("svc.local.", RecordSet{Type: dns.TypeA, Records: []string{"10.0.0.1"}, TTL: 5})

	rs, ok := s.Get("svc.local.")
	if !ok {
		t.Fatal("expected entry to exist")
	}
	rs.Records[0] = "9.9.9.9"

	got, ok := s.Get("svc.local.")
	if !ok {
		t.Fatal("expected entry to still exist")
	}
	if got.Records[0] != "10.0.0.1" {
		t.Errorf("store was mutated via Get: got %s", got.Records[0])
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

// --- Known registry tests (moved from cache_test.go: the "ever registered"
// set now lives on StateStore, not Cache) ---

func TestStateStore_Known_NeverRegistered(t *testing.T) {
	s := NewStateStore()
	if s.Known("never-registered.local.") {
		t.Error("expected Known to return false for a name never registered")
	}
}

func TestStateStore_Known_AfterPut(t *testing.T) {
	s := NewStateStore()
	s.Put("svc.local.", RecordSet{Type: dns.TypeA, Records: []string{"10.0.0.1"}, TTL: 5})

	if !s.Known("svc.local.") {
		t.Error("expected Known to return true after Put")
	}
}

func TestStateStore_Known_SurvivesDelete(t *testing.T) {
	s := NewStateStore()
	s.Put("svc.local.", RecordSet{Type: dns.TypeA, Records: []string{"10.0.0.1"}, TTL: 5})
	s.Delete("svc.local.")

	if !s.Known("svc.local.") {
		t.Error("expected Known to survive Delete")
	}
	if s.Has("svc.local.") {
		t.Error("expected Has to return false after Delete")
	}
}

func TestStateStore_Known_SurvivesReplaceAllOmission(t *testing.T) {
	s := NewStateStore()
	s.Put("old.local.", RecordSet{Type: dns.TypeA, Records: []string{"10.0.0.1"}, TTL: 5})
	s.ReplaceAll(map[string]RecordSet{
		"new.local.": {Type: dns.TypeA, Records: []string{"10.0.0.2"}, TTL: 5},
	})

	if !s.Known("old.local.") {
		t.Error("expected Known to survive a ReplaceAll that omits the name")
	}
	if s.Has("old.local.") {
		t.Error("expected Has to return false after ReplaceAll omits the name")
	}
}

func TestStateStore_Known_AfterAddRecords_NewName(t *testing.T) {
	s := NewStateStore()
	if _, err := s.AddRecords("new.local.", []string{"10.0.0.1"}, 5); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if !s.Known("new.local.") {
		t.Error("expected Known to return true after AddRecords creates a new service")
	}
}

// --- Service count cap tests ---

// TestStateStore_Known_PruneKeepsWholeReplaceAllPayload covers the one path
// where the rebuild can fire partway through marking a batch: ReplaceAll marks
// each name of the new payload in turn, so a prune tripped mid-loop must not
// drop the names already marked. It cannot, because ReplaceAll installs the
// payload as the live set before marking and the rebuild sources from there.
func TestStateStore_Known_PruneKeepsWholeReplaceAllPayload(t *testing.T) {
	s := NewStateStore()

	// Fill the registry to its cap without growing the live set, so the first
	// mark inside ReplaceAll is the one that trips the prune.
	for i := range maxKnownNames {
		name := fmt.Sprintf("cycled%d.local.", i)
		s.Put(name, RecordSet{Type: dns.TypeA, Records: []string{"10.0.0.1"}, TTL: 5})
		s.Delete(name)
	}

	payload := make(map[string]RecordSet, 50)
	for i := range 50 {
		payload[fmt.Sprintf("bulk%d.local.", i)] = RecordSet{
			Type: dns.TypeA, Records: []string{"10.0.0.2"}, TTL: 5,
		}
	}
	s.ReplaceAll(payload)

	for name := range payload {
		if !s.Known(name) {
			t.Errorf("%s from the replacement payload is not known after the prune", name)
		}
	}
	if len(s.known) != len(payload) {
		t.Errorf("expected the pruned registry to hold exactly the %d payload names, got %d",
			len(payload), len(s.known))
	}
}

func fillToCapacity(t *testing.T, s *StateStore) {
	t.Helper()
	for i := range maxServices {
		name := fmt.Sprintf("svc%d.local.", i)
		if err := s.Put(name, RecordSet{Type: dns.TypeA, Records: []string{"10.0.0.1"}, TTL: 5}); err != nil {
			t.Fatalf("unexpected error filling to capacity at %s: %v", name, err)
		}
	}
}

func TestStateStore_Put_NewKeyAtCapacity_Errors(t *testing.T) {
	s := NewStateStore()
	fillToCapacity(t, s)

	if err := s.Put("overflow.local.", RecordSet{Type: dns.TypeA, Records: []string{"10.0.0.2"}, TTL: 5}); err == nil {
		t.Error("expected error adding a new key at capacity")
	}
}

func TestStateStore_Put_UpdateExistingAtCapacity_Allowed(t *testing.T) {
	s := NewStateStore()
	fillToCapacity(t, s)

	// Updating an existing key must still succeed at capacity: it does not
	// grow the service count.
	if err := s.Put("svc0.local.", RecordSet{Type: dns.TypeA, Records: []string{"10.0.0.99"}, TTL: 5}); err != nil {
		t.Errorf("expected update of existing key at capacity to succeed, got %v", err)
	}
	rs, ok := s.Get("svc0.local.")
	if !ok || rs.Records[0] != "10.0.0.99" {
		t.Errorf("expected updated record 10.0.0.99, got ok=%v rs=%v", ok, rs)
	}
}

func TestStateStore_AddRecords_NewServiceAtCapacity_Errors(t *testing.T) {
	s := NewStateStore()
	fillToCapacity(t, s)

	if _, err := s.AddRecords("overflow.local.", []string{"10.0.0.2"}, 5); err == nil {
		t.Error("expected error creating a new service via AddRecords at capacity")
	}
}

// TestStateStore_MarkKnown_PrunesAtCapacity verifies that the known-name
// registry is bounded independently of maxServices: Delete never clears it
// (a deleted name must keep resolving to the fallback IP), so a deployment
// that cycles through many distinct names would otherwise grow it forever.
// Driving this through Put/Delete (rather than writing s.known directly)
// runs in well under a second, so no internals shortcut is needed.
func TestStateStore_MarkKnown_PrunesAtCapacity(t *testing.T) {
	s := NewStateStore()

	// A live service that must survive the prune.
	s.Put("keep1.local.", RecordSet{Type: dns.TypeA, Records: []string{"10.0.0.1"}, TTL: 5})

	// Registered then deleted well before the registry fills up: must be
	// dropped once the registry is rebuilt from the live set.
	s.Put("deleted-early.local.", RecordSet{Type: dns.TypeA, Records: []string{"10.0.0.2"}, TTL: 5})
	s.Delete("deleted-early.local.")

	// Grow the registry to just below its cap without growing the live
	// service count: register then immediately delete a stream of distinct
	// names, each adding one entry to the known-registry but not to services.
	for i := range maxKnownNames - 2 {
		name := fmt.Sprintf("cycled%d.local.", i)
		s.Put(name, RecordSet{Type: dns.TypeA, Records: []string{"10.0.0.3"}, TTL: 5})
		s.Delete(name)
	}

	// One more registration crosses maxKnownNames and must trigger the prune.
	s.Put("keep2.local.", RecordSet{Type: dns.TypeA, Records: []string{"10.0.0.4"}, TTL: 5})

	if len(s.known) >= maxKnownNames {
		t.Fatalf("expected the registry to be pruned below %d, got %d", maxKnownNames, len(s.known))
	}
	if len(s.known) != 2 {
		t.Errorf("expected the pruned registry to hold exactly the 2 live services, got %d", len(s.known))
	}
	if !s.Known("keep1.local.") {
		t.Error("expected a live service to survive the prune")
	}
	if !s.Known("keep2.local.") {
		t.Error("expected the name that triggered the prune to survive it")
	}
	if s.Known("deleted-early.local.") {
		t.Error("expected a name deleted before the prune to be dropped by it")
	}
}
