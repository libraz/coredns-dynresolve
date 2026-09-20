// SPDX-License-Identifier: Apache-2.0

//go:build integration

package dynresolve_test

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// testEnv holds the integration test environment.
type testEnv struct {
	t        *testing.T
	dir      string
	port     int
	apiPort  int
	apiToken string
	cmd      *exec.Cmd
}

// setupEnv creates a test environment with API-only configuration.
func setupEnv(t *testing.T) *testEnv {
	t.Helper()

	dir := t.TempDir()
	coreFile := filepath.Join(dir, "Corefile")

	port := freePort(t)
	apiPort := freeTCPPort(t)
	token := "integration-test-token"

	corefile := fmt.Sprintf(`service.local:%d {
    dynresolve {
        api listen 127.0.0.1:%d
        api token %s
        api allow 127.0.0.0/8
        api rate-limit 50
        ttl 5
        cache 50ms
        fallback 10.0.0.1
    }
    errors
}
`, port, apiPort, token)
	if err := os.WriteFile(coreFile, []byte(corefile), 0o644); err != nil {
		t.Fatal(err)
	}

	binaryPath := findBinary(t)
	cmd := exec.Command(binaryPath, "-conf", coreFile)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		t.Fatalf("failed to start CoreDNS: %v", err)
	}

	env := &testEnv{
		t:        t,
		dir:      dir,
		port:     port,
		apiPort:  apiPort,
		apiToken: token,
		cmd:      cmd,
	}

	waitForServer(t, port)
	waitForHTTP(t, apiPort, token)

	return env
}

func (e *testEnv) teardown() {
	if e.cmd != nil && e.cmd.Process != nil {
		e.cmd.Process.Kill()
		e.cmd.Wait()
	}
}

func (e *testEnv) addr() string {
	return fmt.Sprintf("127.0.0.1:%d", e.port)
}

func (e *testEnv) apiURL(path string) string {
	return fmt.Sprintf("http://127.0.0.1:%d%s", e.apiPort, path)
}

// query sends a DNS query and returns the response.
func (e *testEnv) query(name string, qtype uint16) *dns.Msg {
	e.t.Helper()
	m := new(dns.Msg)
	m.SetQuestion(dns.Fqdn(name), qtype)
	r, err := dns.Exchange(m, e.addr())
	if err != nil {
		e.t.Fatalf("DNS query failed for %s: %v", name, err)
	}
	return r
}

// apiDo sends an HTTP request to the API with authentication.
func (e *testEnv) apiDo(method, path, body string) (int, []byte) {
	e.t.Helper()
	var reader io.Reader
	if body != "" {
		reader = strings.NewReader(body)
	}
	req, err := http.NewRequest(method, e.apiURL(path), reader)
	if err != nil {
		e.t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+e.apiToken)
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatalf("API request %s %s failed: %v", method, path, err)
	}
	defer resp.Body.Close()
	respBody, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, respBody
}

// seed creates a service via API.
func (e *testEnv) seed(name, ip string) {
	e.t.Helper()
	body := fmt.Sprintf(`{"type":"A","records":["%s"],"ttl":5}`, ip)
	status, _ := e.apiDo("PUT", "/v1/services/"+name, body)
	if status != http.StatusOK {
		e.t.Fatalf("seed %s: expected 200, got %d", name, status)
	}
}

// --- Basic Operations ---

func TestIntegration_PutThenResolve(t *testing.T) {
	env := setupEnv(t)
	defer env.teardown()

	env.seed("valkey.service.local", "10.0.0.12")

	r := env.query("valkey.service.local", dns.TypeA)
	assertRcode(t, r, dns.RcodeSuccess)
	assertAnswerCount(t, r, 1)
	assertARecord(t, r, 0, "10.0.0.12")
	assertTTL(t, r, 0, 5)
	assertAuthoritative(t, r)
}

func TestIntegration_MultipleARecords(t *testing.T) {
	env := setupEnv(t)
	defer env.teardown()

	env.apiDo("PUT", "/v1/services/web.service.local",
		`{"type":"A","records":["10.0.0.20","10.0.0.21","10.0.0.22"],"ttl":10}`)

	r := env.query("web.service.local", dns.TypeA)
	assertRcode(t, r, dns.RcodeSuccess)
	assertAnswerCount(t, r, 3)
}

func TestIntegration_FallbackIP_UnknownName(t *testing.T) {
	// Unknown names should NOT get fallback; they should go to next plugin.
	env := setupEnv(t)
	defer env.teardown()

	r := env.query("unknown.service.local", dns.TypeA)
	assertRcode(t, r, dns.RcodeServerFailure)
}

func TestIntegration_FallbackIP_KnownName(t *testing.T) {
	// Fallback should apply to names that were previously registered and resolved.
	env := setupEnv(t)
	defer env.teardown()

	// Register and query to make the name known.
	env.seed("fallback-test.service.local", "10.0.0.42")
	r := env.query("fallback-test.service.local", dns.TypeA)
	assertRcode(t, r, dns.RcodeSuccess)
	assertARecord(t, r, 0, "10.0.0.42")

	// Delete the service and wait for cache to expire.
	env.apiDo("DELETE", "/v1/services/fallback-test.service.local", "")
	time.Sleep(200 * time.Millisecond)

	// Should get fallback IP since the name is known.
	r = env.query("fallback-test.service.local", dns.TypeA)
	assertRcode(t, r, dns.RcodeSuccess)
	a := r.Answer[0].(*dns.A)
	ip := a.A.String()
	if ip != "10.0.0.42" && ip != "10.0.0.1" {
		t.Errorf("expected stale cache or fallback IP, got %s", ip)
	}
}

func TestIntegration_NonAQuery(t *testing.T) {
	env := setupEnv(t)
	defer env.teardown()

	env.seed("valkey.service.local", "10.0.0.12")

	// The name exists with A records, so AAAA is NODATA, not a failure.
	r := env.query("valkey.service.local", dns.TypeAAAA)
	assertRcode(t, r, dns.RcodeSuccess)
	assertAnswerCount(t, r, 0)
	if !r.Authoritative {
		t.Error("expected an authoritative NODATA response")
	}
}

func TestIntegration_DeleteThenFallback(t *testing.T) {
	env := setupEnv(t)
	defer env.teardown()

	env.seed("ephemeral.service.local", "10.0.0.70")
	r := env.query("ephemeral.service.local", dns.TypeA)
	assertARecord(t, r, 0, "10.0.0.70")

	env.apiDo("DELETE", "/v1/services/ephemeral.service.local", "")
	time.Sleep(200 * time.Millisecond)

	r = env.query("ephemeral.service.local", dns.TypeA)
	assertRcode(t, r, dns.RcodeSuccess)
	a := r.Answer[0].(*dns.A)
	ip := a.A.String()
	if ip != "10.0.0.70" && ip != "10.0.0.1" {
		t.Errorf("expected stale or fallback, got %s", ip)
	}
}

func TestIntegration_BulkReplace(t *testing.T) {
	env := setupEnv(t)
	defer env.teardown()

	env.seed("old.service.local", "10.0.0.1")

	env.apiDo("PUT", "/v1/state",
		`{"services":{"new1.service.local":{"type":"A","records":["10.0.0.2"],"ttl":5},"new2.service.local":{"type":"A","records":["10.0.0.3"],"ttl":5}}}`)

	r := env.query("new1.service.local", dns.TypeA)
	assertARecord(t, r, 0, "10.0.0.2")
	r = env.query("new2.service.local", dns.TypeA)
	assertARecord(t, r, 0, "10.0.0.3")

	time.Sleep(200 * time.Millisecond)
	r = env.query("old.service.local", dns.TypeA)
	assertRcode(t, r, dns.RcodeSuccess)
}

func TestIntegration_TCPQuery(t *testing.T) {
	env := setupEnv(t)
	defer env.teardown()

	env.seed("valkey.service.local", "10.0.0.12")

	m := new(dns.Msg)
	m.SetQuestion("valkey.service.local.", dns.TypeA)
	c := new(dns.Client)
	c.Net = "tcp"
	r, _, err := c.Exchange(m, env.addr())
	if err != nil {
		t.Fatalf("TCP query failed: %v", err)
	}
	assertRcode(t, r, dns.RcodeSuccess)
	assertARecord(t, r, 0, "10.0.0.12")
}

func TestIntegration_EDNS0Query(t *testing.T) {
	env := setupEnv(t)
	defer env.teardown()

	env.seed("valkey.service.local", "10.0.0.12")

	m := new(dns.Msg)
	m.SetQuestion("valkey.service.local.", dns.TypeA)
	m.SetEdns0(4096, true)
	r, err := dns.Exchange(m, env.addr())
	if err != nil {
		t.Fatalf("EDNS0 query failed: %v", err)
	}
	assertRcode(t, r, dns.RcodeSuccess)
	assertARecord(t, r, 0, "10.0.0.12")
}

// --- API Functionality ---

func TestIntegration_API_GetService(t *testing.T) {
	env := setupEnv(t)
	defer env.teardown()

	env.seed("get-test.service.local", "10.0.0.80")

	status, body := env.apiDo("GET", "/v1/services/get-test.service.local", "")
	if status != http.StatusOK {
		t.Fatalf("expected 200, got %d", status)
	}
	var resp map[string]any
	json.Unmarshal(body, &resp)
	if resp["name"] != "get-test" {
		t.Errorf("expected short name 'get-test', got %v", resp["name"])
	}
	if resp["fqdn"] != "get-test.service.local" {
		t.Errorf("expected fqdn 'get-test.service.local', got %v", resp["fqdn"])
	}
}

func TestIntegration_API_GetNotFound(t *testing.T) {
	env := setupEnv(t)
	defer env.teardown()

	status, _ := env.apiDo("GET", "/v1/services/nonexistent.service.local", "")
	if status != http.StatusNotFound {
		t.Errorf("expected 404, got %d", status)
	}
}

func TestIntegration_API_ListServices(t *testing.T) {
	env := setupEnv(t)
	defer env.teardown()

	env.seed("svc1.service.local", "10.0.0.1")
	env.seed("svc2.service.local", "10.0.0.2")

	status, body := env.apiDo("GET", "/v1/services", "")
	if status != http.StatusOK {
		t.Fatalf("expected 200, got %d", status)
	}
	var state map[string]any
	json.Unmarshal(body, &state)
	if state["zone"] != "service.local" {
		t.Errorf("expected zone 'service.local', got %v", state["zone"])
	}
	services := state["services"].(map[string]any)
	if len(services) != 2 {
		t.Errorf("expected 2 services, got %d", len(services))
	}
	// Keys should be short names.
	if _, ok := services["svc1"]; !ok {
		t.Errorf("expected short name key 'svc1', got keys: %v", services)
	}
}

// --- Security ---

func TestIntegration_API_AuthRequired(t *testing.T) {
	env := setupEnv(t)
	defer env.teardown()

	req, _ := http.NewRequest("GET", env.apiURL("/v1/services"), nil)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("expected 401, got %d", resp.StatusCode)
	}
}

func TestIntegration_API_AuthWrongToken(t *testing.T) {
	env := setupEnv(t)
	defer env.teardown()

	req, _ := http.NewRequest("GET", env.apiURL("/v1/services"), nil)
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

func TestIntegration_API_PutInvalidIP(t *testing.T) {
	env := setupEnv(t)
	defer env.teardown()

	status, _ := env.apiDo("PUT", "/v1/services/bad.service.local",
		`{"type":"A","records":["not-an-ip"],"ttl":5}`)
	if status != http.StatusBadRequest {
		t.Errorf("expected 400, got %d", status)
	}
}

func TestIntegration_API_PutInvalidType(t *testing.T) {
	env := setupEnv(t)
	defer env.teardown()

	status, _ := env.apiDo("PUT", "/v1/services/bad.service.local",
		`{"type":"AAAA","records":["::1"],"ttl":5}`)
	if status != http.StatusBadRequest {
		t.Errorf("expected 400, got %d", status)
	}
}

// --- Concurrency ---

func TestIntegration_ConcurrentQueries(t *testing.T) {
	env := setupEnv(t)
	defer env.teardown()

	env.seed("concurrent.service.local", "10.0.0.1")

	var wg sync.WaitGroup
	errors := make(chan error, 100)

	for range 10 {
		wg.Go(func() {
			for range 50 {
				m := new(dns.Msg)
				m.SetQuestion("concurrent.service.local.", dns.TypeA)
				r, err := dns.Exchange(m, env.addr())
				if err != nil {
					errors <- fmt.Errorf("query failed: %w", err)
					return
				}
				if r.Rcode != dns.RcodeSuccess {
					errors <- fmt.Errorf("unexpected rcode: %s", dns.RcodeToString[r.Rcode])
					return
				}
			}
		})
	}
	wg.Wait()
	close(errors)
	for err := range errors {
		t.Error(err)
	}
}

func TestIntegration_ConcurrentWritesAndReads(t *testing.T) {
	env := setupEnv(t)
	defer env.teardown()

	env.seed("concurrent.service.local", "10.0.0.1")

	var wg sync.WaitGroup
	errors := make(chan error, 100)

	// API writers.
	for i := range 5 {
		wg.Go(func() {
			for j := range 10 {
				body := fmt.Sprintf(`{"type":"A","records":["10.%d.%d.1"],"ttl":5}`, i, j)
				status, _ := env.apiDo("PUT", "/v1/services/concurrent.service.local", body)
				if status != http.StatusOK && status != http.StatusTooManyRequests {
					errors <- fmt.Errorf("PUT got unexpected %d", status)
					return
				}
			}
		})
	}

	// DNS readers.
	for range 5 {
		wg.Go(func() {
			for range 20 {
				r := env.query("concurrent.service.local", dns.TypeA)
				if r.Rcode != dns.RcodeSuccess {
					errors <- fmt.Errorf("DNS got rcode %s", dns.RcodeToString[r.Rcode])
					return
				}
			}
		})
	}

	wg.Wait()
	close(errors)
	for err := range errors {
		t.Error(err)
	}
}

// --- Edge Cases ---

func TestIntegration_CaseInsensitiveQuery(t *testing.T) {
	env := setupEnv(t)
	defer env.teardown()

	env.seed("valkey.service.local", "10.0.0.12")

	variants := []string{
		"valkey.service.local",
		"VALKEY.SERVICE.LOCAL",
		"Valkey.Service.Local",
	}
	for _, name := range variants {
		r := env.query(name, dns.TypeA)
		assertRcode(t, r, dns.RcodeSuccess)
		if len(r.Answer) != 1 {
			t.Errorf("query %q: expected 1 answer, got %d", name, len(r.Answer))
			continue
		}
		a := r.Answer[0].(*dns.A)
		if a.A.String() != "10.0.0.12" {
			t.Errorf("query %q: expected 10.0.0.12, got %s", name, a.A.String())
		}
	}
}

func TestIntegration_UnsupportedQueryTypes(t *testing.T) {
	env := setupEnv(t)
	defer env.teardown()

	env.seed("valkey.service.local", "10.0.0.12")

	qtypes := []uint16{dns.TypeAAAA, dns.TypeMX, dns.TypeTXT, dns.TypeCNAME, dns.TypeNS, dns.TypeSOA, dns.TypeSRV, dns.TypePTR}

	// A name the plugin owns answers NODATA for every type it has no records of.
	for _, qtype := range qtypes {
		r := env.query("valkey.service.local", qtype)
		if r.Rcode != dns.RcodeSuccess {
			t.Errorf("owned name, qtype %s: expected NOERROR, got %s",
				dns.TypeToString[qtype], dns.RcodeToString[r.Rcode])
			continue
		}
		if len(r.Answer) != 0 {
			t.Errorf("owned name, qtype %s: expected 0 answers, got %d", dns.TypeToString[qtype], len(r.Answer))
		}
	}

	// A name it does not own is still delegated, and with no plugin after
	// dynresolve in this Corefile that surfaces as SERVFAIL.
	for _, qtype := range qtypes {
		r := env.query("absent.service.local", qtype)
		if r.Rcode != dns.RcodeServerFailure {
			t.Errorf("unowned name, qtype %s: expected SERVFAIL (delegated), got %s",
				dns.TypeToString[qtype], dns.RcodeToString[r.Rcode])
		}
	}
}

func TestIntegration_ManyRecords(t *testing.T) {
	env := setupEnv(t)
	defer env.teardown()

	records := make([]string, 50)
	for i := range 50 {
		records[i] = fmt.Sprintf("10.0.%d.%d", i/256, i%256)
	}
	body, _ := json.Marshal(map[string]any{"type": "A", "records": records, "ttl": 5})
	env.apiDo("PUT", "/v1/services/big.service.local", string(body))

	m := new(dns.Msg)
	m.SetQuestion("big.service.local.", dns.TypeA)
	c := new(dns.Client)
	c.Net = "tcp"
	r, _, err := c.Exchange(m, env.addr())
	if err != nil {
		t.Fatalf("TCP query failed: %v", err)
	}
	assertRcode(t, r, dns.RcodeSuccess)
	assertAnswerCount(t, r, 50)
}

func TestIntegration_ManyServices(t *testing.T) {
	env := setupEnv(t)
	defer env.teardown()

	services := make(map[string]any, 200)
	for i := range 200 {
		name := fmt.Sprintf("svc%d.service.local", i)
		services[name] = map[string]any{
			"type":    "A",
			"records": []string{fmt.Sprintf("10.1.%d.%d", i/256, i%256)},
			"ttl":     5,
		}
	}
	body, _ := json.Marshal(map[string]any{"services": services})
	env.apiDo("PUT", "/v1/state", string(body))

	for _, i := range []int{0, 50, 100, 199} {
		name := fmt.Sprintf("svc%d.service.local", i)
		expectedIP := fmt.Sprintf("10.1.%d.%d", i/256, i%256)
		r := env.query(name, dns.TypeA)
		assertRcode(t, r, dns.RcodeSuccess)
		assertARecord(t, r, 0, expectedIP)
	}
}

func TestIntegration_NoCrossContamination(t *testing.T) {
	env := setupEnv(t)
	defer env.teardown()

	env.seed("svc-a.service.local", "10.0.0.1")
	env.seed("svc-b.service.local", "10.0.0.2")

	for range 20 {
		r1 := env.query("svc-a.service.local", dns.TypeA)
		assertARecord(t, r1, 0, "10.0.0.1")
		r2 := env.query("svc-b.service.local", dns.TypeA)
		assertARecord(t, r2, 0, "10.0.0.2")
	}
}

func TestIntegration_ResponseHeaders(t *testing.T) {
	env := setupEnv(t)
	defer env.teardown()

	env.seed("valkey.service.local", "10.0.0.12")

	r := env.query("valkey.service.local", dns.TypeA)
	assertAuthoritative(t, r)
	if len(r.Question) != 1 {
		t.Fatalf("expected 1 question, got %d", len(r.Question))
	}
	if r.Question[0].Name != "valkey.service.local." {
		t.Errorf("expected question name valkey.service.local., got %s", r.Question[0].Name)
	}
}

func TestIntegration_DefaultTTL(t *testing.T) {
	env := setupEnv(t)
	defer env.teardown()

	env.apiDo("PUT", "/v1/services/zero-ttl.service.local",
		`{"type":"A","records":["10.0.0.1"],"ttl":0}`)

	r := env.query("zero-ttl.service.local", dns.TypeA)
	assertRcode(t, r, dns.RcodeSuccess)
	assertTTL(t, r, 0, 5) // plugin default
}

// --- Short Name Support ---

func TestIntegration_ShortName_PutAndResolve(t *testing.T) {
	env := setupEnv(t)
	defer env.teardown()

	// PUT with short name.
	status, body := env.apiDo("PUT", "/v1/services/valkey",
		`{"type":"A","records":["10.0.0.12"],"ttl":5}`)
	if status != http.StatusOK {
		t.Fatalf("expected 200, got %d", status)
	}
	var resp map[string]any
	json.Unmarshal(body, &resp)
	if resp["name"] != "valkey" {
		t.Errorf("expected name 'valkey', got %v", resp["name"])
	}
	if resp["fqdn"] != "valkey.service.local" {
		t.Errorf("expected fqdn 'valkey.service.local', got %v", resp["fqdn"])
	}

	// Resolve via DNS with FQDN.
	r := env.query("valkey.service.local", dns.TypeA)
	assertRcode(t, r, dns.RcodeSuccess)
	assertARecord(t, r, 0, "10.0.0.12")
}

func TestIntegration_ShortName_GetAndDelete(t *testing.T) {
	env := setupEnv(t)
	defer env.teardown()

	env.apiDo("PUT", "/v1/services/myapp",
		`{"type":"A","records":["10.0.0.50"],"ttl":5}`)

	// GET with short name.
	status, body := env.apiDo("GET", "/v1/services/myapp", "")
	if status != http.StatusOK {
		t.Fatalf("expected 200, got %d", status)
	}
	var resp map[string]any
	json.Unmarshal(body, &resp)
	if resp["name"] != "myapp" {
		t.Errorf("expected name 'myapp', got %v", resp["name"])
	}

	// DELETE with short name.
	status, _ = env.apiDo("DELETE", "/v1/services/myapp", "")
	if status != http.StatusNoContent {
		t.Errorf("expected 204, got %d", status)
	}

	// Verify deleted.
	status, _ = env.apiDo("GET", "/v1/services/myapp", "")
	if status != http.StatusNotFound {
		t.Errorf("expected 404 after delete, got %d", status)
	}
}

func TestIntegration_ShortName_BulkState(t *testing.T) {
	env := setupEnv(t)
	defer env.teardown()

	// PUT /v1/state with short names.
	status, body := env.apiDo("PUT", "/v1/state",
		`{"services":{"app1":{"type":"A","records":["10.0.0.1"],"ttl":5},"app2":{"type":"A","records":["10.0.0.2"],"ttl":5}}}`)
	if status != http.StatusOK {
		t.Fatalf("expected 200, got %d", status)
	}
	var resp map[string]any
	json.Unmarshal(body, &resp)
	if resp["zone"] != "service.local" {
		t.Errorf("expected zone 'service.local', got %v", resp["zone"])
	}

	// Resolve via DNS.
	r := env.query("app1.service.local", dns.TypeA)
	assertRcode(t, r, dns.RcodeSuccess)
	assertARecord(t, r, 0, "10.0.0.1")

	r = env.query("app2.service.local", dns.TypeA)
	assertRcode(t, r, dns.RcodeSuccess)
	assertARecord(t, r, 0, "10.0.0.2")
}

func TestIntegration_ShortName_FullNameAlsoWorks(t *testing.T) {
	env := setupEnv(t)
	defer env.teardown()

	// PUT with full name.
	env.apiDo("PUT", "/v1/services/valkey.service.local",
		`{"type":"A","records":["10.0.0.12"],"ttl":5}`)

	// GET with short name should find it.
	status, _ := env.apiDo("GET", "/v1/services/valkey", "")
	if status != http.StatusOK {
		t.Errorf("expected 200 with short name lookup, got %d", status)
	}
}

// --- Record-Level Operations ---

func TestIntegration_AddRecords(t *testing.T) {
	env := setupEnv(t)
	defer env.teardown()

	// Create service.
	env.apiDo("PUT", "/v1/services/web",
		`{"type":"A","records":["10.0.0.20"],"ttl":5}`)

	// Add records.
	status, body := env.apiDo("POST", "/v1/services/web/records",
		`{"records":["10.0.0.21","10.0.0.22"]}`)
	if status != http.StatusOK {
		t.Fatalf("expected 200, got %d", status)
	}
	var resp map[string]any
	json.Unmarshal(body, &resp)
	records := resp["records"].([]any)
	if len(records) != 3 {
		t.Errorf("expected 3 records, got %d", len(records))
	}
	if resp["name"] != "web" {
		t.Errorf("expected name 'web', got %v", resp["name"])
	}
	if resp["fqdn"] != "web.service.local" {
		t.Errorf("expected fqdn 'web.service.local', got %v", resp["fqdn"])
	}

	// Verify DNS resolves all 3.
	r := env.query("web.service.local", dns.TypeA)
	assertRcode(t, r, dns.RcodeSuccess)
	assertAnswerCount(t, r, 3)
}

func TestIntegration_AddRecords_NewService(t *testing.T) {
	env := setupEnv(t)
	defer env.teardown()

	// Add records to a non-existent service (should create it).
	status, body := env.apiDo("POST", "/v1/services/brand-new/records",
		`{"records":["10.0.0.99"],"ttl":10}`)
	if status != http.StatusOK {
		t.Fatalf("expected 200, got %d", status)
	}
	var resp map[string]any
	json.Unmarshal(body, &resp)
	if resp["name"] != "brand-new" {
		t.Errorf("expected name 'brand-new', got %v", resp["name"])
	}

	// Verify DNS resolves.
	r := env.query("brand-new.service.local", dns.TypeA)
	assertRcode(t, r, dns.RcodeSuccess)
	assertARecord(t, r, 0, "10.0.0.99")
}

func TestIntegration_AddRecords_NoDuplicate(t *testing.T) {
	env := setupEnv(t)
	defer env.teardown()

	env.apiDo("PUT", "/v1/services/dedup",
		`{"type":"A","records":["10.0.0.1"],"ttl":5}`)

	// Add including a duplicate.
	status, body := env.apiDo("POST", "/v1/services/dedup/records",
		`{"records":["10.0.0.1","10.0.0.2"]}`)
	if status != http.StatusOK {
		t.Fatalf("expected 200, got %d", status)
	}
	var resp map[string]any
	json.Unmarshal(body, &resp)
	records := resp["records"].([]any)
	if len(records) != 2 {
		t.Errorf("expected 2 records (no dup), got %d: %v", len(records), records)
	}
}

func TestIntegration_RemoveRecords_Partial(t *testing.T) {
	env := setupEnv(t)
	defer env.teardown()

	env.apiDo("PUT", "/v1/services/multi",
		`{"type":"A","records":["10.0.0.1","10.0.0.2","10.0.0.3"],"ttl":5}`)

	// Remove one record.
	status, body := env.apiDo("DELETE", "/v1/services/multi/records",
		`{"records":["10.0.0.2"]}`)
	if status != http.StatusOK {
		t.Fatalf("expected 200, got %d", status)
	}
	var resp map[string]any
	json.Unmarshal(body, &resp)
	records := resp["records"].([]any)
	if len(records) != 2 {
		t.Errorf("expected 2 records remaining, got %d", len(records))
	}

	// Verify DNS resolves with 2 records.
	r := env.query("multi.service.local", dns.TypeA)
	assertRcode(t, r, dns.RcodeSuccess)
	assertAnswerCount(t, r, 2)
}

func TestIntegration_RemoveRecords_AllRemoved(t *testing.T) {
	env := setupEnv(t)
	defer env.teardown()

	env.apiDo("PUT", "/v1/services/removable",
		`{"type":"A","records":["10.0.0.1"],"ttl":5}`)

	// Remove all records — service should be deleted.
	status, _ := env.apiDo("DELETE", "/v1/services/removable/records",
		`{"records":["10.0.0.1"]}`)
	if status != http.StatusNoContent {
		t.Errorf("expected 204, got %d", status)
	}

	// Verify service is gone.
	status, _ = env.apiDo("GET", "/v1/services/removable", "")
	if status != http.StatusNotFound {
		t.Errorf("expected 404 after removing all records, got %d", status)
	}
}

func TestIntegration_RemoveRecords_NotFound(t *testing.T) {
	env := setupEnv(t)
	defer env.teardown()

	status, _ := env.apiDo("DELETE", "/v1/services/nonexistent/records",
		`{"records":["10.0.0.1"]}`)
	if status != http.StatusNotFound {
		t.Errorf("expected 404, got %d", status)
	}
}

func TestIntegration_AddRecords_InvalidIP(t *testing.T) {
	env := setupEnv(t)
	defer env.teardown()

	status, _ := env.apiDo("POST", "/v1/services/bad/records",
		`{"records":["not-an-ip"]}`)
	if status != http.StatusBadRequest {
		t.Errorf("expected 400, got %d", status)
	}
}

func TestIntegration_AddRecords_EmptyRecords(t *testing.T) {
	env := setupEnv(t)
	defer env.teardown()

	status, _ := env.apiDo("POST", "/v1/services/bad/records",
		`{"records":[]}`)
	if status != http.StatusBadRequest {
		t.Errorf("expected 400, got %d", status)
	}
}

// --- Persistence ---

// setupEnvWithPersist creates a test environment with persistence enabled.
func setupEnvWithPersist(t *testing.T) (*testEnv, string) {
	t.Helper()

	dir := t.TempDir()
	coreFile := filepath.Join(dir, "Corefile")
	persistPath := filepath.Join(dir, "state.json")

	port := freePort(t)
	apiPort := freeTCPPort(t)
	token := "integration-test-token"

	corefile := fmt.Sprintf(`service.local:%d {
    dynresolve {
        api listen 127.0.0.1:%d
        api token %s
        api allow 127.0.0.0/8
        api rate-limit 50
        api persist %s
        ttl 5
        cache 50ms
        fallback 10.0.0.1
    }
    errors
}
`, port, apiPort, token, persistPath)
	if err := os.WriteFile(coreFile, []byte(corefile), 0o644); err != nil {
		t.Fatal(err)
	}

	binaryPath := findBinary(t)
	cmd := exec.Command(binaryPath, "-conf", coreFile)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		t.Fatalf("failed to start CoreDNS: %v", err)
	}

	env := &testEnv{
		t:        t,
		dir:      dir,
		port:     port,
		apiPort:  apiPort,
		apiToken: token,
		cmd:      cmd,
	}

	waitForServer(t, port)
	waitForHTTP(t, apiPort, token)

	return env, persistPath
}

func TestIntegration_Persist_PutCreatesFile(t *testing.T) {
	env, persistPath := setupEnvWithPersist(t)
	defer env.teardown()

	env.seed("persist-test", "10.0.0.42")

	// Verify persist file was created.
	data, err := os.ReadFile(persistPath)
	if err != nil {
		t.Fatalf("persist file not created: %v", err)
	}

	var state struct {
		Services map[string]json.RawMessage `json:"services"`
	}
	if err := json.Unmarshal(data, &state); err != nil {
		t.Fatalf("invalid persist file JSON: %v", err)
	}
	if _, ok := state.Services["persist-test"]; !ok {
		t.Errorf("expected persist-test in state file, got keys: %v", state.Services)
	}
}

func TestIntegration_Persist_RestoreOnRestart(t *testing.T) {
	env, persistPath := setupEnvWithPersist(t)

	// Write data via API.
	env.seed("restore-svc", "10.0.0.99")

	// Verify data is resolvable.
	r := env.query("restore-svc.service.local", dns.TypeA)
	assertRcode(t, r, dns.RcodeSuccess)
	assertARecord(t, r, 0, "10.0.0.99")

	// Verify persist file exists.
	if _, err := os.ReadFile(persistPath); err != nil {
		t.Fatalf("persist file not found: %v", err)
	}

	// Stop CoreDNS.
	env.teardown()

	// Restart with same Corefile (same ports).
	coreFile := filepath.Join(env.dir, "Corefile")
	binaryPath := findBinary(t)
	cmd := exec.Command(binaryPath, "-conf", coreFile)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		t.Fatalf("failed to restart CoreDNS: %v", err)
	}
	env.cmd = cmd
	defer env.teardown()

	waitForServer(t, env.port)
	waitForHTTP(t, env.apiPort, env.apiToken)

	// Verify data was restored from persist file.
	r = env.query("restore-svc.service.local", dns.TypeA)
	assertRcode(t, r, dns.RcodeSuccess)
	assertARecord(t, r, 0, "10.0.0.99")
}

func TestIntegration_Persist_DeleteUpdatesFile(t *testing.T) {
	env, persistPath := setupEnvWithPersist(t)
	defer env.teardown()

	env.seed("del-persist", "10.0.0.50")

	// Delete the service.
	status, _ := env.apiDo("DELETE", "/v1/services/del-persist", "")
	if status != http.StatusNoContent {
		t.Fatalf("expected 204, got %d", status)
	}

	// Verify persist file reflects deletion.
	data, err := os.ReadFile(persistPath)
	if err != nil {
		t.Fatalf("persist file read error: %v", err)
	}

	var state struct {
		Services map[string]json.RawMessage `json:"services"`
	}
	json.Unmarshal(data, &state)
	if _, ok := state.Services["del-persist"]; ok {
		t.Error("expected del-persist to be removed from persist file")
	}
}

// --- Helpers ---

func findBinary(t *testing.T) string {
	t.Helper()
	candidates := []string{"../../coredns"}
	for _, c := range candidates {
		if _, err := os.Stat(c); err == nil {
			abs, _ := filepath.Abs(c)
			return abs
		}
	}
	path, err := exec.LookPath("coredns")
	if err == nil {
		return path
	}
	t.Skip("coredns binary not found; run 'make build' first")
	return ""
}

func freePort(t *testing.T) int {
	t.Helper()
	l, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.LocalAddr().(*net.UDPAddr).Port
}

func freeTCPPort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

func waitForServer(t *testing.T, port int) {
	t.Helper()
	addr := fmt.Sprintf("127.0.0.1:%d", port)
	m := new(dns.Msg)
	m.SetQuestion("version.bind.", dns.TypeTXT)
	m.Question[0].Qclass = dns.ClassCHAOS
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		_, err := dns.Exchange(m, addr)
		if err == nil {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("CoreDNS did not start within 5 seconds on port %d", port)
}

func waitForHTTP(t *testing.T, port int, token string) {
	t.Helper()
	url := fmt.Sprintf("http://127.0.0.1:%d/v1/services", port)
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		req, _ := http.NewRequest("GET", url, nil)
		req.Header.Set("Authorization", "Bearer "+token)
		resp, err := http.DefaultClient.Do(req)
		if err == nil {
			resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("API server did not start within 5 seconds on port %d", port)
}

func assertRcode(t *testing.T, r *dns.Msg, expected int) {
	t.Helper()
	if r.Rcode != expected {
		t.Errorf("expected rcode %s, got %s", dns.RcodeToString[expected], dns.RcodeToString[r.Rcode])
	}
}

func assertAnswerCount(t *testing.T, r *dns.Msg, expected int) {
	t.Helper()
	if len(r.Answer) != expected {
		t.Fatalf("expected %d answers, got %d", expected, len(r.Answer))
	}
}

func assertARecord(t *testing.T, r *dns.Msg, idx int, expectedIP string) {
	t.Helper()
	if idx >= len(r.Answer) {
		t.Fatalf("answer index %d out of range (have %d answers)", idx, len(r.Answer))
	}
	a, ok := r.Answer[idx].(*dns.A)
	if !ok {
		t.Fatalf("answer[%d]: expected A record, got %T", idx, r.Answer[idx])
	}
	if a.A.String() != expectedIP {
		t.Errorf("answer[%d]: expected %s, got %s", idx, expectedIP, a.A.String())
	}
}

func assertTTL(t *testing.T, r *dns.Msg, idx int, expected uint32) {
	t.Helper()
	if idx >= len(r.Answer) {
		t.Fatalf("answer index %d out of range", idx)
	}
	if r.Answer[idx].Header().Ttl != expected {
		t.Errorf("answer[%d]: expected TTL %d, got %d", idx, expected, r.Answer[idx].Header().Ttl)
	}
}

func assertAuthoritative(t *testing.T, r *dns.Msg) {
	t.Helper()
	if !r.Authoritative {
		t.Error("expected Authoritative flag to be set")
	}
}
