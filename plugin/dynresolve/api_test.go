// SPDX-License-Identifier: Apache-2.0

package dynresolve

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
	"golang.org/x/time/rate"
)

func newTestAPIServer(store *StateStore) (*APIServer, *httptest.Server) {
	cfg := apiConfig{
		listenAddr: "127.0.0.1:0",
		token:      "test-token",
		rateLimit:  rate.Limit(100),
	}
	api := NewAPIServer(cfg, store)
	ts := httptest.NewServer(api.server.Handler)
	return api, ts
}

func newTestAPIServerWithZone(store *StateStore, zone string) (*APIServer, *httptest.Server) {
	cfg := apiConfig{
		listenAddr: "127.0.0.1:0",
		token:      "test-token",
		rateLimit:  rate.Limit(100),
		zone:       zone,
	}
	api := NewAPIServer(cfg, store)
	ts := httptest.NewServer(api.server.Handler)
	return api, ts
}

func doRequest(t *testing.T, ts *httptest.Server, method, path, body string) *http.Response {
	t.Helper()
	var bodyReader *strings.Reader
	if body != "" {
		bodyReader = strings.NewReader(body)
	} else {
		bodyReader = strings.NewReader("")
	}
	req, err := http.NewRequest(method, ts.URL+path, bodyReader)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer test-token")
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

// --- Handler Tests ---

func TestAPI_ListServices_Empty(t *testing.T) {
	store := NewStateStore()
	_, ts := newTestAPIServer(store)
	defer ts.Close()

	resp := doRequest(t, ts, "GET", "/v1/services", "")
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d", resp.StatusCode)
	}
	var state statePayload
	json.NewDecoder(resp.Body).Decode(&state)
	if len(state.Services) != 0 {
		t.Errorf("expected empty services, got %d", len(state.Services))
	}
}

func TestAPI_ListServices_WithData(t *testing.T) {
	store := NewStateStore()
	store.Put("svc.local.", RecordSet{Type: dns.TypeA, Records: []string{"10.0.0.1"}, TTL: 5})
	_, ts := newTestAPIServer(store)
	defer ts.Close()

	resp := doRequest(t, ts, "GET", "/v1/services", "")
	defer resp.Body.Close()

	var state statePayload
	json.NewDecoder(resp.Body).Decode(&state)
	if len(state.Services) != 1 {
		t.Fatalf("expected 1 service, got %d", len(state.Services))
	}
	entry, ok := state.Services["svc.local"]
	if !ok {
		t.Fatal("expected svc.local in response")
	}
	if entry.Records[0] != "10.0.0.1" {
		t.Errorf("expected 10.0.0.1, got %s", entry.Records[0])
	}
}

func TestAPI_GetService_Found(t *testing.T) {
	store := NewStateStore()
	store.Put("svc.local.", RecordSet{Type: dns.TypeA, Records: []string{"10.0.0.1"}, TTL: 5})
	_, ts := newTestAPIServer(store)
	defer ts.Close()

	resp := doRequest(t, ts, "GET", "/v1/services/svc.local", "")
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d", resp.StatusCode)
	}
	var svc apiServiceResponse
	json.NewDecoder(resp.Body).Decode(&svc)
	if svc.Name != "svc.local" {
		t.Errorf("expected name svc.local, got %s", svc.Name)
	}
}

func TestAPI_GetService_NotFound(t *testing.T) {
	store := NewStateStore()
	_, ts := newTestAPIServer(store)
	defer ts.Close()

	resp := doRequest(t, ts, "GET", "/v1/services/nonexistent.local", "")
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusNotFound {
		t.Errorf("expected 404, got %d", resp.StatusCode)
	}
}

func TestAPI_PutService_Valid(t *testing.T) {
	store := NewStateStore()
	_, ts := newTestAPIServer(store)
	defer ts.Close()

	resp := doRequest(t, ts, "PUT", "/v1/services/svc.local", `{"type":"A","records":["10.0.0.1"],"ttl":5}`)
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d", resp.StatusCode)
	}
	rs, ok := store.Get("svc.local.")
	if !ok {
		t.Fatal("expected entry in store")
	}
	if rs.Records[0] != "10.0.0.1" {
		t.Errorf("expected 10.0.0.1, got %s", rs.Records[0])
	}
}

func TestAPI_PutService_InvalidIP(t *testing.T) {
	store := NewStateStore()
	_, ts := newTestAPIServer(store)
	defer ts.Close()

	resp := doRequest(t, ts, "PUT", "/v1/services/svc.local", `{"type":"A","records":["not-an-ip"],"ttl":5}`)
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("expected 400, got %d", resp.StatusCode)
	}
}

func TestAPI_PutService_InvalidType(t *testing.T) {
	store := NewStateStore()
	_, ts := newTestAPIServer(store)
	defer ts.Close()

	resp := doRequest(t, ts, "PUT", "/v1/services/svc.local", `{"type":"AAAA","records":["::1"],"ttl":5}`)
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("expected 400, got %d", resp.StatusCode)
	}
}

func TestAPI_PutService_EmptyRecords(t *testing.T) {
	store := NewStateStore()
	_, ts := newTestAPIServer(store)
	defer ts.Close()

	resp := doRequest(t, ts, "PUT", "/v1/services/svc.local", `{"type":"A","records":[],"ttl":5}`)
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("expected 400, got %d", resp.StatusCode)
	}
}

func TestAPI_PutService_NameNormalization(t *testing.T) {
	store := NewStateStore()
	_, ts := newTestAPIServer(store)
	defer ts.Close()

	resp := doRequest(t, ts, "PUT", "/v1/services/FOO.Local", `{"type":"A","records":["10.0.0.1"],"ttl":5}`)
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d", resp.StatusCode)
	}
	_, ok := store.Get("foo.local.")
	if !ok {
		t.Error("expected normalized name foo.local. in store")
	}
}

func TestAPI_PutService_InvalidJSON(t *testing.T) {
	store := NewStateStore()
	_, ts := newTestAPIServer(store)
	defer ts.Close()

	resp := doRequest(t, ts, "PUT", "/v1/services/svc.local", "{broken")
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("expected 400, got %d", resp.StatusCode)
	}
}

func TestAPI_DeleteService_Found(t *testing.T) {
	store := NewStateStore()
	store.Put("svc.local.", RecordSet{Type: dns.TypeA, Records: []string{"10.0.0.1"}, TTL: 5})
	_, ts := newTestAPIServer(store)
	defer ts.Close()

	resp := doRequest(t, ts, "DELETE", "/v1/services/svc.local", "")
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusNoContent {
		t.Errorf("expected 204, got %d", resp.StatusCode)
	}
	_, ok := store.Get("svc.local.")
	if ok {
		t.Error("expected entry to be deleted")
	}
}

func TestAPI_DeleteService_NotFound(t *testing.T) {
	store := NewStateStore()
	_, ts := newTestAPIServer(store)
	defer ts.Close()

	resp := doRequest(t, ts, "DELETE", "/v1/services/nonexistent.local", "")
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusNotFound {
		t.Errorf("expected 404, got %d", resp.StatusCode)
	}
}

func TestAPI_PutState_BulkReplace(t *testing.T) {
	store := NewStateStore()
	store.Put("old.local.", RecordSet{Type: dns.TypeA, Records: []string{"10.0.0.1"}, TTL: 5})
	_, ts := newTestAPIServer(store)
	defer ts.Close()

	resp := doRequest(t, ts, "PUT", "/v1/state", `{"services":{"new.local":{"type":"A","records":["10.0.0.2"],"ttl":5}}}`)
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d", resp.StatusCode)
	}
	_, ok := store.Get("old.local.")
	if ok {
		t.Error("expected old entry to be gone")
	}
	_, ok = store.Get("new.local.")
	if !ok {
		t.Error("expected new entry to exist")
	}
}

func TestAPI_PutState_InvalidEntry(t *testing.T) {
	store := NewStateStore()
	_, ts := newTestAPIServer(store)
	defer ts.Close()

	resp := doRequest(t, ts, "PUT", "/v1/state", `{"services":{"svc.local":{"type":"CNAME","records":["other.local"],"ttl":5}}}`)
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("expected 400, got %d", resp.StatusCode)
	}
}

// --- TTL Ceiling Tests ---

func TestAPI_PutService_TTLExceedsMax(t *testing.T) {
	store := NewStateStore()
	_, ts := newTestAPIServer(store)
	defer ts.Close()

	resp := doRequest(t, ts, "PUT", "/v1/services/svc.local",
		`{"type":"A","records":["10.0.0.1"],"ttl":4294967295}`)
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("expected 400 for TTL exceeding maximum, got %d", resp.StatusCode)
	}
}

func TestAPI_PutService_TTLAtMax_Accepted(t *testing.T) {
	store := NewStateStore()
	_, ts := newTestAPIServer(store)
	defer ts.Close()

	resp := doRequest(t, ts, "PUT", "/v1/services/svc.local",
		fmt.Sprintf(`{"type":"A","records":["10.0.0.1"],"ttl":%d}`, maxTTL))
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Errorf("expected 200 for TTL at maximum, got %d", resp.StatusCode)
	}
}

func TestAPI_PutService_TTLZero_Accepted(t *testing.T) {
	store := NewStateStore()
	_, ts := newTestAPIServer(store)
	defer ts.Close()

	resp := doRequest(t, ts, "PUT", "/v1/services/svc.local",
		`{"type":"A","records":["10.0.0.1"],"ttl":0}`)
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Errorf("expected 200 for TTL 0 (plugin default), got %d", resp.StatusCode)
	}
}

func TestAPI_AddRecords_TTLExceedsMax(t *testing.T) {
	store := NewStateStore()
	_, ts := newTestAPIServer(store)
	defer ts.Close()

	resp := doRequest(t, ts, "POST", "/v1/services/svc.local/records",
		`{"records":["10.0.0.1"],"ttl":4294967295}`)
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("expected 400 for TTL exceeding maximum, got %d", resp.StatusCode)
	}
}

func TestAPI_PutState_TTLExceedsMax(t *testing.T) {
	store := NewStateStore()
	_, ts := newTestAPIServer(store)
	defer ts.Close()

	resp := doRequest(t, ts, "PUT", "/v1/state",
		`{"services":{"svc.local":{"type":"A","records":["10.0.0.1"],"ttl":4294967295}}}`)
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("expected 400 for TTL exceeding maximum, got %d", resp.StatusCode)
	}
}

// --- Bulk Service Count Cap Tests ---

func TestAPI_PutState_TooManyServices(t *testing.T) {
	store := NewStateStore()
	_, ts := newTestAPIServer(store)
	defer ts.Close()

	var sb strings.Builder
	sb.WriteString(`{"services":{`)
	for i := 0; i <= maxServices; i++ {
		if i > 0 {
			sb.WriteString(",")
		}
		fmt.Fprintf(&sb, `"svc%d":{"type":"A","records":["10.0.0.1"],"ttl":5}`, i)
	}
	sb.WriteString(`}}`)

	resp := doRequest(t, ts, "PUT", "/v1/state", sb.String())
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("expected 400 for exceeding maxServices (%d), got %d", maxServices, resp.StatusCode)
	}
}

// --- Record-Level Tests ---

func TestAPI_AddRecords_ToExisting(t *testing.T) {
	store := NewStateStore()
	store.Put("svc.local.", RecordSet{Type: 1, Records: []string{"10.0.0.1"}, TTL: 5})
	_, ts := newTestAPIServer(store)
	defer ts.Close()

	resp := doRequest(t, ts, "POST", "/v1/services/svc.local/records",
		`{"records":["10.0.0.2","10.0.0.3"]}`)
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d", resp.StatusCode)
	}

	var svc apiServiceResponse
	json.NewDecoder(resp.Body).Decode(&svc)
	if len(svc.Records) != 3 {
		t.Fatalf("expected 3 records, got %d: %v", len(svc.Records), svc.Records)
	}
}

func TestAPI_AddRecords_NewService(t *testing.T) {
	store := NewStateStore()
	_, ts := newTestAPIServer(store)
	defer ts.Close()

	resp := doRequest(t, ts, "POST", "/v1/services/new.local/records",
		`{"records":["10.0.0.1"],"ttl":10}`)
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d", resp.StatusCode)
	}

	rs, ok := store.Get("new.local.")
	if !ok {
		t.Fatal("expected service to be created")
	}
	if rs.Records[0] != "10.0.0.1" {
		t.Errorf("expected 10.0.0.1, got %s", rs.Records[0])
	}
	if rs.TTL != 10 {
		t.Errorf("expected TTL 10, got %d", rs.TTL)
	}
}

func TestAPI_AddRecords_NoDuplicates(t *testing.T) {
	store := NewStateStore()
	store.Put("svc.local.", RecordSet{Type: 1, Records: []string{"10.0.0.1"}, TTL: 5})
	_, ts := newTestAPIServer(store)
	defer ts.Close()

	resp := doRequest(t, ts, "POST", "/v1/services/svc.local/records",
		`{"records":["10.0.0.1","10.0.0.2"]}`)
	defer resp.Body.Close()

	var svc apiServiceResponse
	json.NewDecoder(resp.Body).Decode(&svc)
	// 10.0.0.1 already exists, should not be duplicated.
	if len(svc.Records) != 2 {
		t.Errorf("expected 2 records (no duplicate), got %d: %v", len(svc.Records), svc.Records)
	}
}

func TestAPI_AddRecords_InvalidIP(t *testing.T) {
	store := NewStateStore()
	_, ts := newTestAPIServer(store)
	defer ts.Close()

	resp := doRequest(t, ts, "POST", "/v1/services/svc.local/records",
		`{"records":["not-an-ip"]}`)
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("expected 400, got %d", resp.StatusCode)
	}
}

func TestAPI_AddRecords_Empty(t *testing.T) {
	store := NewStateStore()
	_, ts := newTestAPIServer(store)
	defer ts.Close()

	resp := doRequest(t, ts, "POST", "/v1/services/svc.local/records",
		`{"records":[]}`)
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("expected 400, got %d", resp.StatusCode)
	}
}

func TestAPI_RemoveRecords_Partial(t *testing.T) {
	store := NewStateStore()
	store.Put("svc.local.", RecordSet{Type: 1, Records: []string{"10.0.0.1", "10.0.0.2", "10.0.0.3"}, TTL: 5})
	_, ts := newTestAPIServer(store)
	defer ts.Close()

	resp := doRequest(t, ts, "DELETE", "/v1/services/svc.local/records",
		`{"records":["10.0.0.2"]}`)
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d", resp.StatusCode)
	}

	var svc apiServiceResponse
	json.NewDecoder(resp.Body).Decode(&svc)
	if len(svc.Records) != 2 {
		t.Fatalf("expected 2 records, got %d: %v", len(svc.Records), svc.Records)
	}
	for _, r := range svc.Records {
		if r == "10.0.0.2" {
			t.Error("expected 10.0.0.2 to be removed")
		}
	}
}

func TestAPI_RemoveRecords_AllRemoved_DeletesService(t *testing.T) {
	store := NewStateStore()
	store.Put("svc.local.", RecordSet{Type: 1, Records: []string{"10.0.0.1"}, TTL: 5})
	_, ts := newTestAPIServer(store)
	defer ts.Close()

	resp := doRequest(t, ts, "DELETE", "/v1/services/svc.local/records",
		`{"records":["10.0.0.1"]}`)
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusNoContent {
		t.Errorf("expected 204 when all records removed, got %d", resp.StatusCode)
	}
	_, ok := store.Get("svc.local.")
	if ok {
		t.Error("expected service to be deleted when all records removed")
	}
}

func TestAPI_RemoveRecords_NotFound(t *testing.T) {
	store := NewStateStore()
	_, ts := newTestAPIServer(store)
	defer ts.Close()

	resp := doRequest(t, ts, "DELETE", "/v1/services/nonexistent.local/records",
		`{"records":["10.0.0.1"]}`)
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusNotFound {
		t.Errorf("expected 404, got %d", resp.StatusCode)
	}
}

func TestAPI_RemoveRecords_Empty(t *testing.T) {
	store := NewStateStore()
	_, ts := newTestAPIServer(store)
	defer ts.Close()

	resp := doRequest(t, ts, "DELETE", "/v1/services/svc.local/records",
		`{"records":[]}`)
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("expected 400, got %d", resp.StatusCode)
	}
}

// --- Validation Tests ---

func TestAPI_PutService_MixedValidInvalidIPs(t *testing.T) {
	store := NewStateStore()
	_, ts := newTestAPIServer(store)
	defer ts.Close()

	// API now rejects on first invalid IP (strict validation).
	resp := doRequest(t, ts, "PUT", "/v1/services/svc.local",
		`{"type":"A","records":["10.0.0.1","not-valid","10.0.0.2"],"ttl":5}`)
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("expected 400 for mixed valid/invalid IPs, got %d", resp.StatusCode)
	}
}

func TestAPI_PutService_IPv6Rejected(t *testing.T) {
	store := NewStateStore()
	_, ts := newTestAPIServer(store)
	defer ts.Close()

	resp := doRequest(t, ts, "PUT", "/v1/services/svc.local",
		`{"type":"A","records":["::1"],"ttl":5}`)
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("expected 400 for IPv6, got %d", resp.StatusCode)
	}
}

func TestAPI_PutState_InvalidJSON(t *testing.T) {
	store := NewStateStore()
	_, ts := newTestAPIServer(store)
	defer ts.Close()

	resp := doRequest(t, ts, "PUT", "/v1/state", `{broken`)
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("expected 400, got %d", resp.StatusCode)
	}
}

func TestAPI_PutState_MultipleServices(t *testing.T) {
	store := NewStateStore()
	_, ts := newTestAPIServer(store)
	defer ts.Close()

	body := `{"services":{
		"svc1.local":{"type":"A","records":["10.0.0.1"],"ttl":5},
		"svc2.local":{"type":"A","records":["10.0.0.2"],"ttl":10},
		"svc3.local":{"type":"A","records":["10.0.0.3","10.0.0.4"],"ttl":15}
	}}`
	resp := doRequest(t, ts, "PUT", "/v1/state", body)
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d", resp.StatusCode)
	}

	for _, name := range []string{"svc1.local.", "svc2.local.", "svc3.local."} {
		if _, ok := store.Get(name); !ok {
			t.Errorf("expected %s in store", name)
		}
	}
	rs, _ := store.Get("svc3.local.")
	if len(rs.Records) != 2 {
		t.Errorf("expected 2 records for svc3, got %d", len(rs.Records))
	}
}

func TestAPI_PutState_PartialInvalid(t *testing.T) {
	store := NewStateStore()
	_, ts := newTestAPIServer(store)
	defer ts.Close()

	// One valid, one invalid type → whole request rejected.
	body := `{"services":{
		"good.local":{"type":"A","records":["10.0.0.1"],"ttl":5},
		"bad.local":{"type":"AAAA","records":["::1"],"ttl":5}
	}}`
	resp := doRequest(t, ts, "PUT", "/v1/state", body)
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("expected 400, got %d", resp.StatusCode)
	}
	// Store should not be modified on partial failure.
	if _, ok := store.Get("good.local."); ok {
		t.Error("expected store to be unchanged on partial failure")
	}
}

// --- Middleware Tests ---

func TestAPI_Auth_MissingToken(t *testing.T) {
	store := NewStateStore()
	_, ts := newTestAPIServer(store)
	defer ts.Close()

	req, _ := http.NewRequest("GET", ts.URL+"/v1/services", nil)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("expected 401, got %d", resp.StatusCode)
	}
}

func TestAPI_Auth_WrongToken(t *testing.T) {
	store := NewStateStore()
	_, ts := newTestAPIServer(store)
	defer ts.Close()

	req, _ := http.NewRequest("GET", ts.URL+"/v1/services", nil)
	req.Header.Set("Authorization", "Bearer wrong-token")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("expected 401, got %d", resp.StatusCode)
	}
}

func TestAPI_Auth_NonBearerScheme(t *testing.T) {
	store := NewStateStore()
	_, ts := newTestAPIServer(store)
	defer ts.Close()

	req, _ := http.NewRequest("GET", ts.URL+"/v1/services", nil)
	req.Header.Set("Authorization", "Basic dXNlcjpwYXNz")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("expected 401 for non-Bearer scheme, got %d", resp.StatusCode)
	}
}

func TestAPI_Auth_ValidToken(t *testing.T) {
	store := NewStateStore()
	_, ts := newTestAPIServer(store)
	defer ts.Close()

	resp := doRequest(t, ts, "GET", "/v1/services", "")
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Errorf("expected 200, got %d", resp.StatusCode)
	}
}

func TestAPI_IPRestrict_Allowed(t *testing.T) {
	store := NewStateStore()
	_, cidr, _ := net.ParseCIDR("127.0.0.0/8")
	cfg := apiConfig{
		listenAddr:  "127.0.0.1:0",
		token:       "test-token",
		allowedNets: []*net.IPNet{cidr},
		rateLimit:   rate.Limit(100),
	}
	api := NewAPIServer(cfg, store)
	ts := httptest.NewServer(api.server.Handler)
	defer ts.Close()

	resp := doRequest(t, ts, "GET", "/v1/services", "")
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Errorf("expected 200 from allowed IP, got %d", resp.StatusCode)
	}
}

func TestAPI_IPRestrict_Denied(t *testing.T) {
	store := NewStateStore()
	_, cidr, _ := net.ParseCIDR("192.168.0.0/16")
	cfg := apiConfig{
		listenAddr:  "127.0.0.1:0",
		token:       "test-token",
		allowedNets: []*net.IPNet{cidr},
		rateLimit:   rate.Limit(100),
	}
	api := NewAPIServer(cfg, store)
	ts := httptest.NewServer(api.server.Handler)
	defer ts.Close()

	resp := doRequest(t, ts, "GET", "/v1/services", "")
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusForbidden {
		t.Errorf("expected 403 from denied IP, got %d", resp.StatusCode)
	}
}

func TestAPI_RateLimit_Exceeded(t *testing.T) {
	store := NewStateStore()
	cfg := apiConfig{
		listenAddr: "127.0.0.1:0",
		token:      "test-token",
		rateLimit:  rate.Limit(2),
	}
	api := NewAPIServer(cfg, store)
	ts := httptest.NewServer(api.server.Handler)
	defer ts.Close()

	got429 := false
	for range 10 {
		resp := doRequest(t, ts, "PUT", "/v1/services/svc.local", `{"type":"A","records":["10.0.0.1"],"ttl":5}`)
		if resp.StatusCode == http.StatusTooManyRequests {
			got429 = true
			resp.Body.Close()
			break
		}
		resp.Body.Close()
	}
	if !got429 {
		t.Error("expected 429 after exceeding rate limit")
	}
}

func TestAPI_RateLimit_GetNotLimited(t *testing.T) {
	store := NewStateStore()
	cfg := apiConfig{
		listenAddr: "127.0.0.1:0",
		token:      "test-token",
		rateLimit:  rate.Limit(1),
	}
	api := NewAPIServer(cfg, store)
	ts := httptest.NewServer(api.server.Handler)
	defer ts.Close()

	for range 20 {
		resp := doRequest(t, ts, "GET", "/v1/services", "")
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("expected 200 for GET, got %d", resp.StatusCode)
		}
		resp.Body.Close()
	}
}

// --- Server Lifecycle ---

func TestAPI_ServerStartStop(t *testing.T) {
	store := NewStateStore()
	api := NewAPIServer(apiConfig{
		listenAddr: "127.0.0.1:0",
		token:      "test-token",
		rateLimit:  rate.Limit(100),
	}, store)

	if err := api.Start(); err != nil {
		t.Fatalf("failed to start: %v", err)
	}

	addr := api.ln.Addr().String()
	req, _ := http.NewRequest("GET", "http://"+addr+"/v1/services", nil)
	req.Header.Set("Authorization", "Bearer test-token")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("request failed: %v", err)
	}
	resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Errorf("expected 200, got %d", resp.StatusCode)
	}

	if err := api.Stop(); err != nil {
		t.Errorf("failed to stop: %v", err)
	}
}

// --- TLS Tests ---

// generateTestCert creates a self-signed TLS certificate and key for testing.
func generateTestCert(t *testing.T) (certPath, keyPath string) {
	t.Helper()
	dir := t.TempDir()
	certPath = filepath.Join(dir, "cert.pem")
	keyPath = filepath.Join(dir, "key.pem")

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "localhost"},
		NotBefore:    time.Now(),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.IPv4(127, 0, 0, 1)},
	}

	certDER, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}

	certF, err := os.Create(certPath)
	if err != nil {
		t.Fatal(err)
	}
	pem.Encode(certF, &pem.Block{Type: "CERTIFICATE", Bytes: certDER})
	certF.Close()

	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	keyF, err := os.Create(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	pem.Encode(keyF, &pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	keyF.Close()

	return certPath, keyPath
}

func TestAPI_TLS_StartAndRequest(t *testing.T) {
	certPath, keyPath := generateTestCert(t)
	store := NewStateStore()

	api := NewAPIServer(apiConfig{
		listenAddr: "127.0.0.1:0",
		token:      "tls-token",
		rateLimit:  rate.Limit(100),
		tlsCert:    certPath,
		tlsKey:     keyPath,
	}, store)

	if err := api.Start(); err != nil {
		t.Fatalf("failed to start TLS server: %v", err)
	}
	defer api.Stop()

	// Create HTTP client that trusts the self-signed cert.
	client := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		},
	}

	addr := api.ln.Addr().String()
	req, _ := http.NewRequest("GET", "https://"+addr+"/v1/services", nil)
	req.Header.Set("Authorization", "Bearer tls-token")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("HTTPS request failed: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Errorf("expected 200, got %d", resp.StatusCode)
	}
	if resp.TLS == nil {
		t.Error("expected TLS connection")
	}
}

func TestAPI_TLS_PutAndGet(t *testing.T) {
	certPath, keyPath := generateTestCert(t)
	store := NewStateStore()

	api := NewAPIServer(apiConfig{
		listenAddr: "127.0.0.1:0",
		token:      "tls-token",
		rateLimit:  rate.Limit(100),
		tlsCert:    certPath,
		tlsKey:     keyPath,
	}, store)

	if err := api.Start(); err != nil {
		t.Fatalf("failed to start: %v", err)
	}
	defer api.Stop()

	client := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		},
	}
	addr := api.ln.Addr().String()

	// PUT a service.
	body := strings.NewReader(`{"type":"A","records":["10.0.0.1"],"ttl":5}`)
	req, _ := http.NewRequest("PUT", "https://"+addr+"/v1/services/tls-svc.local", body)
	req.Header.Set("Authorization", "Bearer tls-token")
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("PUT failed: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("PUT expected 200, got %d", resp.StatusCode)
	}

	// GET it back.
	req, _ = http.NewRequest("GET", "https://"+addr+"/v1/services/tls-svc.local", nil)
	req.Header.Set("Authorization", "Bearer tls-token")
	resp, err = client.Do(req)
	if err != nil {
		t.Fatalf("GET failed: %v", err)
	}
	defer resp.Body.Close()

	var svc apiServiceResponse
	json.NewDecoder(resp.Body).Decode(&svc)
	if svc.Records[0] != "10.0.0.1" {
		t.Errorf("expected 10.0.0.1, got %s", svc.Records[0])
	}
}

func TestAPI_TLS_PlaintextRejected(t *testing.T) {
	certPath, keyPath := generateTestCert(t)
	store := NewStateStore()

	api := NewAPIServer(apiConfig{
		listenAddr: "127.0.0.1:0",
		token:      "tls-token",
		rateLimit:  rate.Limit(100),
		tlsCert:    certPath,
		tlsKey:     keyPath,
	}, store)

	if err := api.Start(); err != nil {
		t.Fatalf("failed to start: %v", err)
	}
	defer api.Stop()

	addr := api.ln.Addr().String()

	// Plaintext HTTP to a TLS server should fail or return a non-200 response.
	req, _ := http.NewRequest("GET", "http://"+addr+"/v1/services", nil)
	req.Header.Set("Authorization", "Bearer tls-token")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return // connection error is expected
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusOK {
		t.Error("expected plaintext request to TLS server to not succeed")
	}
}

func TestAPI_TLS_InvalidCertPath(t *testing.T) {
	store := NewStateStore()
	api := NewAPIServer(apiConfig{
		listenAddr: "127.0.0.1:0",
		token:      "tls-token",
		rateLimit:  rate.Limit(100),
		tlsCert:    "/nonexistent/cert.pem",
		tlsKey:     "/nonexistent/key.pem",
	}, store)

	err := api.Start()
	if err == nil {
		api.Stop()
		t.Fatal("expected error for invalid cert path")
	}
}

// --- Zone restriction tests ---

func TestAPI_ZoneRestriction_ShortName(t *testing.T) {
	store := NewStateStore()
	_, ts := newTestAPIServerWithZone(store, "service.local.")
	defer ts.Close()

	// Short name should be expanded to FQDN within zone.
	resp := doRequest(t, ts, "PUT", "/v1/services/valkey", `{"type":"A","records":["10.0.0.1"],"ttl":5}`)
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Errorf("expected 200, got %d", resp.StatusCode)
	}

	var body apiServiceResponse
	json.NewDecoder(resp.Body).Decode(&body)
	if body.Name != "valkey" {
		t.Errorf("expected short name 'valkey', got %q", body.Name)
	}
	if body.FQDN != "valkey.service.local" {
		t.Errorf("expected fqdn 'valkey.service.local', got %q", body.FQDN)
	}

	// Verify DNS lookup works with FQDN.
	rs, ok := store.Get("valkey.service.local.")
	if !ok {
		t.Fatal("expected store entry with FQDN key")
	}
	if rs.Records[0] != "10.0.0.1" {
		t.Errorf("expected 10.0.0.1, got %s", rs.Records[0])
	}
}

func TestAPI_ZoneRestriction_FullNameAlsoWorks(t *testing.T) {
	store := NewStateStore()
	_, ts := newTestAPIServerWithZone(store, "service.local.")
	defer ts.Close()

	// Full name should also be accepted (zone suffix stripped then re-added).
	resp := doRequest(t, ts, "PUT", "/v1/services/valkey.service.local", `{"type":"A","records":["10.0.0.1"],"ttl":5}`)
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Errorf("expected 200, got %d", resp.StatusCode)
	}

	var body apiServiceResponse
	json.NewDecoder(resp.Body).Decode(&body)
	if body.Name != "valkey" {
		t.Errorf("expected short name 'valkey', got %q", body.Name)
	}
	if body.FQDN != "valkey.service.local" {
		t.Errorf("expected fqdn 'valkey.service.local', got %q", body.FQDN)
	}
}

func TestAPI_ZoneRestriction_GetShortName(t *testing.T) {
	store := NewStateStore()
	_, ts := newTestAPIServerWithZone(store, "service.local.")
	defer ts.Close()

	doRequest(t, ts, "PUT", "/v1/services/valkey", `{"type":"A","records":["10.0.0.1"],"ttl":5}`)

	resp := doRequest(t, ts, "GET", "/v1/services/valkey", "")
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Errorf("expected 200, got %d", resp.StatusCode)
	}

	var body apiServiceResponse
	json.NewDecoder(resp.Body).Decode(&body)
	if body.Name != "valkey" {
		t.Errorf("expected short name 'valkey', got %q", body.Name)
	}
	if body.FQDN != "valkey.service.local" {
		t.Errorf("expected fqdn 'valkey.service.local', got %q", body.FQDN)
	}
}

func TestAPI_ZoneRestriction_DeleteShortName(t *testing.T) {
	store := NewStateStore()
	_, ts := newTestAPIServerWithZone(store, "service.local.")
	defer ts.Close()

	doRequest(t, ts, "PUT", "/v1/services/valkey", `{"type":"A","records":["10.0.0.1"],"ttl":5}`)

	resp := doRequest(t, ts, "DELETE", "/v1/services/valkey", "")
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		t.Errorf("expected 204, got %d", resp.StatusCode)
	}

	_, ok := store.Get("valkey.service.local.")
	if ok {
		t.Error("expected entry to be deleted")
	}
}

func TestAPI_ZoneRestriction_ListShortNames(t *testing.T) {
	store := NewStateStore()
	_, ts := newTestAPIServerWithZone(store, "service.local.")
	defer ts.Close()

	doRequest(t, ts, "PUT", "/v1/services/valkey", `{"type":"A","records":["10.0.0.1"],"ttl":5}`)

	resp := doRequest(t, ts, "GET", "/v1/services", "")
	defer resp.Body.Close()

	var body statePayload
	json.NewDecoder(resp.Body).Decode(&body)
	if _, ok := body.Services["valkey"]; !ok {
		t.Errorf("expected short name key 'valkey', got keys: %v", body.Services)
	}
}

func TestAPI_ZoneRestriction_PutStateShortNames(t *testing.T) {
	store := NewStateStore()
	_, ts := newTestAPIServerWithZone(store, "service.local.")
	defer ts.Close()

	body := `{"services":{"valkey":{"type":"A","records":["10.0.0.1"],"ttl":5},"web":{"type":"A","records":["10.0.0.2"],"ttl":5}}}`
	resp := doRequest(t, ts, "PUT", "/v1/state", body)
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Errorf("expected 200, got %d", resp.StatusCode)
	}

	// Verify stored with FQDN keys.
	_, ok := store.Get("valkey.service.local.")
	if !ok {
		t.Error("expected valkey.service.local. in store")
	}
	_, ok = store.Get("web.service.local.")
	if !ok {
		t.Error("expected web.service.local. in store")
	}
}

func TestAPI_ZoneRestriction_AddRecordsShortName(t *testing.T) {
	store := NewStateStore()
	_, ts := newTestAPIServerWithZone(store, "service.local.")
	defer ts.Close()

	resp := doRequest(t, ts, "POST", "/v1/services/valkey/records", `{"records":["10.0.0.1"]}`)
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Errorf("expected 200, got %d", resp.StatusCode)
	}

	var body apiServiceResponse
	json.NewDecoder(resp.Body).Decode(&body)
	if body.Name != "valkey" {
		t.Errorf("expected short name 'valkey', got %q", body.Name)
	}
	if body.FQDN != "valkey.service.local" {
		t.Errorf("expected fqdn 'valkey.service.local', got %q", body.FQDN)
	}
}

func TestAPI_ZoneRestriction_NoZone_AllAllowed(t *testing.T) {
	store := NewStateStore()
	_, ts := newTestAPIServerWithZone(store, "")
	defer ts.Close()

	resp := doRequest(t, ts, "PUT", "/v1/services/anything.example.com", `{"type":"A","records":["10.0.0.1"],"ttl":5}`)
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Errorf("expected 200 with no zone restriction, got %d", resp.StatusCode)
	}
}

// --- Persistence Tests ---

func newTestAPIServerWithPersist(store *StateStore, zone, persistPath string) (*APIServer, *httptest.Server) {
	cfg := apiConfig{
		listenAddr:  "127.0.0.1:0",
		token:       "test-token",
		rateLimit:   rate.Limit(100),
		zone:        zone,
		persistPath: persistPath,
	}
	api := NewAPIServer(cfg, store)
	ts := httptest.NewServer(api.server.Handler)
	return api, ts
}

func TestAPI_Persist_PutService(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "state.json")
	store := NewStateStore()
	_, ts := newTestAPIServerWithPersist(store, "service.local.", path)
	defer ts.Close()

	req, _ := http.NewRequest("PUT", ts.URL+"/v1/services/valkey", strings.NewReader(`{"type":"A","records":["10.0.0.1"],"ttl":5}`))
	req.Header.Set("Authorization", "Bearer test-token")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d", resp.StatusCode)
	}

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("persist file not created: %v", err)
	}

	var state statePayload
	if err := json.Unmarshal(data, &state); err != nil {
		t.Fatalf("invalid persist file: %v", err)
	}
	entry, ok := state.Services["valkey"]
	if !ok {
		t.Fatal("expected valkey in persisted state")
	}
	if entry.Records[0] != "10.0.0.1" {
		t.Errorf("expected 10.0.0.1, got %s", entry.Records[0])
	}
}

func TestAPI_Persist_DeleteService(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "state.json")
	store := NewStateStore()
	store.Put("valkey.service.local.", RecordSet{Type: dns.TypeA, Records: []string{"10.0.0.1"}, TTL: 5})
	_, ts := newTestAPIServerWithPersist(store, "service.local.", path)
	defer ts.Close()

	req, _ := http.NewRequest("DELETE", ts.URL+"/v1/services/valkey", nil)
	req.Header.Set("Authorization", "Bearer test-token")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("expected 204, got %d", resp.StatusCode)
	}

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("persist file not created: %v", err)
	}

	var state statePayload
	json.Unmarshal(data, &state)
	if len(state.Services) != 0 {
		t.Errorf("expected empty services after delete, got %v", state.Services)
	}
}

func TestAPI_Persist_LoadOnStartup(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "state.json")

	// Write a persist file.
	initial := `{"services":{"valkey":{"type":"A","records":["10.0.0.1"],"ttl":5}}}`
	os.WriteFile(path, []byte(initial), 0o644)

	store := NewStateStore()
	api, ts := newTestAPIServerWithPersist(store, "service.local.", path)
	defer ts.Close()

	// Load persisted state.
	api.LoadState()

	// Verify state was loaded.
	rs, ok := store.Get("valkey.service.local.")
	if !ok {
		t.Fatal("expected valkey to be loaded from persist file")
	}
	if rs.Records[0] != "10.0.0.1" {
		t.Errorf("expected 10.0.0.1, got %s", rs.Records[0])
	}
}

func TestAPI_Persist_FileNotExist(t *testing.T) {
	store := NewStateStore()
	api, ts := newTestAPIServerWithPersist(store, "service.local.", "/nonexistent/path/state.json")
	defer ts.Close()

	// A missing file is a normal first run: the store stays empty and, unlike a
	// file that failed to load, persistence must NOT be suppressed — otherwise
	// a fresh deployment would never write its state at all.
	api.LoadState()

	if len(store.GetAll()) != 0 {
		t.Errorf("expected an empty store, got %d entries", len(store.GetAll()))
	}
	if api.loadFailed {
		t.Error("a missing persist file must not suppress persistence")
	}
}

func TestAPI_Persist_Disabled(t *testing.T) {
	store := NewStateStore()
	_, ts := newTestAPIServer(store)
	defer ts.Close()

	// PUT should work without persistence.
	req, _ := http.NewRequest("PUT", ts.URL+"/v1/services/valkey.test.", strings.NewReader(`{"type":"A","records":["10.0.0.1"],"ttl":5}`))
	req.Header.Set("Authorization", "Bearer test-token")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d", resp.StatusCode)
	}
}

func TestAPI_Persist_WriteFail_NonFatal(t *testing.T) {
	// Use a path where writing will fail (directory doesn't exist).
	store := NewStateStore()
	_, ts := newTestAPIServerWithPersist(store, "service.local.", "/nonexistent/dir/state.json")
	defer ts.Close()

	// PUT should still succeed even though persist fails.
	req, _ := http.NewRequest("PUT", ts.URL+"/v1/services/valkey", strings.NewReader(`{"type":"A","records":["10.0.0.1"],"ttl":5}`))
	req.Header.Set("Authorization", "Bearer test-token")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 even with persist failure, got %d", resp.StatusCode)
	}
}

func TestAPI_RemoveRecords_ValidatesIP(t *testing.T) {
	store := NewStateStore()
	store.Put("svc.service.local.", RecordSet{Type: dns.TypeA, Records: []string{"10.0.0.1", "10.0.0.2"}, TTL: 5})
	_, ts := newTestAPIServerWithZone(store, "service.local.")
	defer ts.Close()

	// Valid IP should be accepted and remove the record.
	req, _ := http.NewRequest("DELETE", ts.URL+"/v1/services/svc/records",
		strings.NewReader(`{"records":["10.0.0.1"]}`))
	req.Header.Set("Authorization", "Bearer test-token")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d", resp.StatusCode)
	}

	// Verify the record was removed.
	rs, ok := store.Get("svc.service.local.")
	if !ok {
		t.Fatal("expected service to exist")
	}
	if len(rs.Records) != 1 || rs.Records[0] != "10.0.0.2" {
		t.Errorf("expected [10.0.0.2], got %v", rs.Records)
	}
}

func TestAPI_RemoveRecords_InvalidIP(t *testing.T) {
	store := NewStateStore()
	store.Put("svc.service.local.", RecordSet{Type: dns.TypeA, Records: []string{"10.0.0.1"}, TTL: 5})
	_, ts := newTestAPIServerWithZone(store, "service.local.")
	defer ts.Close()

	req, _ := http.NewRequest("DELETE", ts.URL+"/v1/services/svc/records",
		strings.NewReader(`{"records":["not-an-ip"]}`))
	req.Header.Set("Authorization", "Bearer test-token")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("expected 400, got %d", resp.StatusCode)
	}
}

func TestAPI_ZoneApexName_Rejected(t *testing.T) {
	store := NewStateStore()
	_, ts := newTestAPIServerWithZone(store, "service.local.")
	defer ts.Close()

	// Using the zone name itself as a service name should be rejected.
	req, _ := http.NewRequest("PUT", ts.URL+"/v1/services/service.local",
		strings.NewReader(`{"type":"A","records":["10.0.0.1"],"ttl":5}`))
	req.Header.Set("Authorization", "Bearer test-token")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("expected 400 for zone apex name, got %d", resp.StatusCode)
	}
}

func TestAPI_Persist_LoadState_InvalidEntries(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "state.json")

	// Write a persist file with one valid and one invalid entry.
	data := `{"services":{"good":{"type":"A","records":["10.0.0.1"],"ttl":5},"bad":{"type":"AAAA","records":["::1"],"ttl":5}}}`
	os.WriteFile(path, []byte(data), 0o644)

	store := NewStateStore()
	api, ts := newTestAPIServerWithPersist(store, "service.local.", path)
	defer ts.Close()

	// LoadState is non-fatal and skips invalid entries.
	api.LoadState()

	// Valid entry should be loaded.
	_, ok := store.Get("good.service.local.")
	if !ok {
		t.Error("expected valid entry to be loaded")
	}
}

func TestAPI_Persist_LoadState_UnparseableJSON(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "state.json")
	os.WriteFile(path, []byte(`not json at all`), 0o644)

	store := NewStateStore()
	// A corrupt reload must not destroy good in-memory state: pre-populate
	// before LoadState and confirm it survives, rather than asserting an
	// empty store stays empty (which would pass either way).
	store.Put("keep.service.local.", RecordSet{Type: dns.TypeA, Records: []string{"10.0.0.9"}, TTL: 5})
	api, ts := newTestAPIServerWithPersist(store, "service.local.", path)
	defer ts.Close()

	api.LoadState()

	rs, ok := store.Get("keep.service.local.")
	if !ok || rs.Records[0] != "10.0.0.9" {
		t.Errorf("expected pre-existing entry to survive an unparseable persist file, got ok=%v rs=%v", ok, rs)
	}
}

func TestAPI_Persist_LoadState_TruncatedJSON(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "state.json")
	os.WriteFile(path, []byte(`{"services":`), 0o644)

	store := NewStateStore()
	// Same rationale as TestAPI_Persist_LoadState_UnparseableJSON above.
	store.Put("keep.service.local.", RecordSet{Type: dns.TypeA, Records: []string{"10.0.0.9"}, TTL: 5})
	api, ts := newTestAPIServerWithPersist(store, "service.local.", path)
	defer ts.Close()

	api.LoadState()

	rs, ok := store.Get("keep.service.local.")
	if !ok || rs.Records[0] != "10.0.0.9" {
		t.Errorf("expected pre-existing entry to survive a truncated persist file, got ok=%v rs=%v", ok, rs)
	}
}

func TestAPI_Persist_LoadState_TooManyServices(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "state.json")

	var sb strings.Builder
	sb.WriteString(`{"services":{`)
	for i := 0; i <= maxServices; i++ {
		if i > 0 {
			sb.WriteString(",")
		}
		fmt.Fprintf(&sb, `"svc%d":{"type":"A","records":["10.0.0.1"],"ttl":5}`, i)
	}
	sb.WriteString(`}}`)
	os.WriteFile(path, []byte(sb.String()), 0o644)

	store := NewStateStore()
	// Same rationale as TestAPI_Persist_LoadState_UnparseableJSON above.
	store.Put("keep.service.local.", RecordSet{Type: dns.TypeA, Records: []string{"10.0.0.9"}, TTL: 5})
	api, ts := newTestAPIServerWithPersist(store, "service.local.", path)
	defer ts.Close()

	api.LoadState()

	rs, ok := store.Get("keep.service.local.")
	if !ok || rs.Records[0] != "10.0.0.9" {
		t.Errorf("expected pre-existing entry to survive an oversized persist file, got ok=%v rs=%v", ok, rs)
	}
}

func TestAPI_StopPersists(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "state.json")
	store := NewStateStore()
	store.Put("stop-test.service.local.", RecordSet{Type: dns.TypeA, Records: []string{"10.0.0.1"}, TTL: 5})

	cfg := apiConfig{
		listenAddr:  "127.0.0.1:0",
		token:       "test-token",
		rateLimit:   rate.Limit(100),
		zone:        "service.local.",
		persistPath: path,
	}
	api := NewAPIServer(cfg, store)
	if err := api.Start(); err != nil {
		t.Fatal(err)
	}

	// Stop should persist the state.
	if err := api.Stop(); err != nil {
		t.Fatalf("Stop error: %v", err)
	}

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("persist file not created on stop: %v", err)
	}

	var state statePayload
	json.Unmarshal(data, &state)
	if _, ok := state.Services["stop-test"]; !ok {
		t.Error("expected stop-test in persisted state after Stop()")
	}
}

func TestAPI_AddRecords_ExceedsLimit(t *testing.T) {
	store := NewStateStore()
	// Pre-populate with 60 records.
	records := make([]string, 60)
	for i := range records {
		records[i] = fmt.Sprintf("10.0.%d.%d", i/256, i%256)
	}
	store.Put("full.service.local.", RecordSet{Type: dns.TypeA, Records: records, TTL: 5})
	_, ts := newTestAPIServerWithZone(store, "service.local.")
	defer ts.Close()

	// Try to add 10 more (total 70 > 64 limit).
	body := `{"records":["10.1.0.1","10.1.0.2","10.1.0.3","10.1.0.4","10.1.0.5","10.1.0.6","10.1.0.7","10.1.0.8","10.1.0.9","10.1.0.10"]}`
	req, _ := http.NewRequest("POST", ts.URL+"/v1/services/full/records", strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer test-token")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("expected 400 for exceeding record limit, got %d", resp.StatusCode)
	}
}

func TestAPI_PutService_ExceedsRecordLimit(t *testing.T) {
	store := NewStateStore()
	_, ts := newTestAPIServerWithZone(store, "service.local.")
	defer ts.Close()

	// Build a request with 65 records.
	records := make([]string, 0, 65)
	for i := range 65 {
		records = append(records, fmt.Sprintf("10.0.%d.%d", i/256, i%256))
	}
	body := fmt.Sprintf(`{"type":"A","records":["%s"],"ttl":5}`, strings.Join(records, `","`))
	req, _ := http.NewRequest("PUT", ts.URL+"/v1/services/too-many", strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer test-token")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("expected 400 for exceeding record limit, got %d", resp.StatusCode)
	}
}

func TestAPI_InvalidServiceName_Rejected(t *testing.T) {
	store := NewStateStore()
	_, ts := newTestAPIServerWithZone(store, "service.local.")
	defer ts.Close()

	invalidNames := []string{
		"-leading-hyphen",
		"trailing-hyphen-",
		"has_underscore",
		strings.Repeat("a", 64), // label too long
	}
	for _, name := range invalidNames {
		req, _ := http.NewRequest("PUT", ts.URL+"/v1/services/"+name,
			strings.NewReader(`{"type":"A","records":["10.0.0.1"],"ttl":5}`))
		req.Header.Set("Authorization", "Bearer test-token")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("name %q: %v", name, err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest {
			t.Errorf("name %q: expected 400, got %d", name, resp.StatusCode)
		}
	}
}

// --- Service count cap: API-level boundary tests ---

func TestAPI_PutService_NewServiceAtCapacity_Rejected(t *testing.T) {
	store := NewStateStore()
	for i := range maxServices {
		store.Put(fmt.Sprintf("svc%d.local.", i), RecordSet{Type: dns.TypeA, Records: []string{"10.0.0.1"}, TTL: 5})
	}
	_, ts := newTestAPIServer(store)
	defer ts.Close()

	resp := doRequest(t, ts, "PUT", "/v1/services/overflow.local", `{"type":"A","records":["10.0.0.2"],"ttl":5}`)
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("expected 400 for a new service once the store is full, got %d", resp.StatusCode)
	}
}

func TestAPI_PutState_ExactlyMaxServices_Accepted(t *testing.T) {
	store := NewStateStore()
	_, ts := newTestAPIServer(store)
	defer ts.Close()

	var sb strings.Builder
	sb.WriteString(`{"services":{`)
	for i := range maxServices {
		if i > 0 {
			sb.WriteString(",")
		}
		fmt.Fprintf(&sb, `"svc%d":{"type":"A","records":["10.0.0.1"],"ttl":5}`, i)
	}
	sb.WriteString(`}}`)

	resp := doRequest(t, ts, "PUT", "/v1/state", sb.String())
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Errorf("expected 200 for exactly maxServices (%d), got %d", maxServices, resp.StatusCode)
	}
}

func TestAPI_PutService_ExactlyMaxRecords_Accepted(t *testing.T) {
	store := NewStateStore()
	_, ts := newTestAPIServer(store)
	defer ts.Close()

	records := make([]string, maxRecordsPerService)
	for i := range records {
		records[i] = fmt.Sprintf("10.0.%d.%d", i/256, i%256)
	}
	body := fmt.Sprintf(`{"type":"A","records":["%s"],"ttl":5}`, strings.Join(records, `","`))

	resp := doRequest(t, ts, "PUT", "/v1/services/at-limit.local", body)
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Errorf("expected 200 for exactly maxRecordsPerService (%d), got %d", maxRecordsPerService, resp.StatusCode)
	}
}

// --- Persist suppression tests ---

// TestAPI_Persist_SuppressedAfterLoadFailure is the regression the
// suppression exists to prevent: once LoadState fails to parse an existing
// file, further writes must leave that file untouched until a full state
// replacement takes over, so records it may still hold are not silently
// overwritten by a store that started empty.
func TestAPI_Persist_SuppressedAfterLoadFailure(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "state.json")
	corrupt := []byte(`not json at all`)
	os.WriteFile(path, corrupt, 0o644)

	store := NewStateStore()
	api, ts := newTestAPIServerWithPersist(store, "service.local.", path)
	defer ts.Close()

	api.LoadState()

	resp := doRequest(t, ts, "PUT", "/v1/services/new-entry", `{"type":"A","records":["10.0.0.1"],"ttl":5}`)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d", resp.StatusCode)
	}

	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("persist file disappeared: %v", err)
	}
	if string(after) != string(corrupt) {
		t.Errorf("expected persist file to remain untouched after a failed load, got %q", after)
	}

	// A full state replacement makes the in-memory state authoritative again
	// and takes over the file.
	resp2 := doRequest(t, ts, "PUT", "/v1/state", `{"services":{"resumed":{"type":"A","records":["10.0.0.2"],"ttl":5}}}`)
	resp2.Body.Close()
	if resp2.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d", resp2.StatusCode)
	}

	final, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("persist file missing after full state replacement: %v", err)
	}
	var state statePayload
	if err := json.Unmarshal(final, &state); err != nil {
		t.Fatalf("persist file not written by full state replacement: %v", err)
	}
	if _, ok := state.Services["resumed"]; !ok {
		t.Errorf("expected 'resumed' in persisted state after PUT /v1/state, got %v", state.Services)
	}
}

func TestAPI_LoadState_CleansUpAbandonedTempFiles(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "state.json")
	os.WriteFile(path, []byte(`{"services":{}}`), 0o644)

	tmpPath := path + ".abc123.tmp"
	os.WriteFile(tmpPath, []byte("leftover"), 0o644)

	store := NewStateStore()
	api, ts := newTestAPIServerWithPersist(store, "service.local.", path)
	defer ts.Close()

	api.LoadState()

	if _, err := os.Stat(tmpPath); !os.IsNotExist(err) {
		t.Errorf("expected abandoned temp file to be removed, stat err = %v", err)
	}
}
