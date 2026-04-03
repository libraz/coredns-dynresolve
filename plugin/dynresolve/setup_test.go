// SPDX-License-Identifier: Apache-2.0

package dynresolve

import (
	"os"
	"testing"
	"time"

	"github.com/coredns/caddy"
)

func TestParseConfig_ValidMinimal(t *testing.T) {
	input := `dynresolve {
		api listen 127.0.0.1:8080
		api token mysecret
	}`
	c := caddy.NewTestController("dns", input)
	cfg, err := parseConfig(c)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.apiListenAddr != "127.0.0.1:8080" {
		t.Errorf("expected listen 127.0.0.1:8080, got %s", cfg.apiListenAddr)
	}
	if cfg.apiToken != "mysecret" {
		t.Errorf("expected token mysecret, got %s", cfg.apiToken)
	}
	if cfg.ttl != 5 {
		t.Errorf("expected default TTL 5, got %d", cfg.ttl)
	}
	if cfg.cacheTTL != 100*time.Millisecond {
		t.Errorf("expected default cache 100ms, got %v", cfg.cacheTTL)
	}
	if cfg.apiRateLimit != 10 {
		t.Errorf("expected default rate-limit 10, got %f", cfg.apiRateLimit)
	}
}

func TestParseConfig_ValidFull(t *testing.T) {
	input := `dynresolve {
		api listen 127.0.0.1:8080
		api token mysecret
		api allow 127.0.0.0/8 10.0.0.0/8
		api rate-limit 20
		api tls /path/to/cert.pem /path/to/key.pem
		ttl 10
		cache 200ms
		fallback 10.0.0.1
	}`
	c := caddy.NewTestController("dns", input)
	cfg, err := parseConfig(c)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.apiListenAddr != "127.0.0.1:8080" {
		t.Errorf("expected listen addr, got %s", cfg.apiListenAddr)
	}
	if cfg.apiToken != "mysecret" {
		t.Errorf("expected token, got %s", cfg.apiToken)
	}
	if len(cfg.apiAllowedCIDRs) != 2 {
		t.Fatalf("expected 2 CIDRs, got %d", len(cfg.apiAllowedCIDRs))
	}
	if cfg.apiRateLimit != 20 {
		t.Errorf("expected rate-limit 20, got %f", cfg.apiRateLimit)
	}
	if cfg.apiTLSCert != "/path/to/cert.pem" {
		t.Errorf("expected TLS cert path, got %s", cfg.apiTLSCert)
	}
	if cfg.apiTLSKey != "/path/to/key.pem" {
		t.Errorf("expected TLS key path, got %s", cfg.apiTLSKey)
	}
	if cfg.ttl != 10 {
		t.Errorf("expected TTL 10, got %d", cfg.ttl)
	}
	if cfg.cacheTTL != 200*time.Millisecond {
		t.Errorf("expected cache 200ms, got %v", cfg.cacheTTL)
	}
	if cfg.fallbackIP.String() != "10.0.0.1" {
		t.Errorf("expected fallback 10.0.0.1, got %v", cfg.fallbackIP)
	}
}

func TestParseConfig_MissingListen(t *testing.T) {
	input := `dynresolve {
		api token mysecret
	}`
	c := caddy.NewTestController("dns", input)
	_, err := parseConfig(c)
	if err == nil {
		t.Fatal("expected error for missing api listen")
	}
}

func TestParseConfig_MissingToken(t *testing.T) {
	input := `dynresolve {
		api listen 127.0.0.1:8080
	}`
	c := caddy.NewTestController("dns", input)
	_, err := parseConfig(c)
	if err == nil {
		t.Fatal("expected error for missing api token")
	}
}

func TestParseConfig_InvalidTTL(t *testing.T) {
	tests := []struct {
		name  string
		input string
	}{
		{"negative", `dynresolve {
			api listen 127.0.0.1:8080
			api token secret
			ttl -1
		}`},
		{"zero", `dynresolve {
			api listen 127.0.0.1:8080
			api token secret
			ttl 0
		}`},
		{"non-numeric", `dynresolve {
			api listen 127.0.0.1:8080
			api token secret
			ttl abc
		}`},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			c := caddy.NewTestController("dns", tc.input)
			_, err := parseConfig(c)
			if err == nil {
				t.Error("expected error for invalid TTL")
			}
		})
	}
}

func TestParseConfig_InvalidCacheDuration(t *testing.T) {
	input := `dynresolve {
		api listen 127.0.0.1:8080
		api token secret
		cache notaduration
	}`
	c := caddy.NewTestController("dns", input)
	_, err := parseConfig(c)
	if err == nil {
		t.Fatal("expected error for invalid cache duration")
	}
}

func TestParseConfig_InvalidFallbackIP(t *testing.T) {
	tests := []struct {
		name  string
		input string
	}{
		{"garbage", `dynresolve {
			api listen 127.0.0.1:8080
			api token secret
			fallback not-an-ip
		}`},
		{"ipv6", `dynresolve {
			api listen 127.0.0.1:8080
			api token secret
			fallback ::1
		}`},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			c := caddy.NewTestController("dns", tc.input)
			_, err := parseConfig(c)
			if err == nil {
				t.Error("expected error for invalid fallback IP")
			}
		})
	}
}

func TestParseConfig_InvalidCIDR(t *testing.T) {
	input := `dynresolve {
		api listen 127.0.0.1:8080
		api token secret
		api allow not-a-cidr
	}`
	c := caddy.NewTestController("dns", input)
	_, err := parseConfig(c)
	if err == nil {
		t.Fatal("expected error for invalid CIDR")
	}
}

func TestParseConfig_InvalidRateLimit(t *testing.T) {
	tests := []struct {
		name  string
		input string
	}{
		{"non-numeric", `dynresolve {
			api listen 127.0.0.1:8080
			api token secret
			api rate-limit abc
		}`},
		{"negative", `dynresolve {
			api listen 127.0.0.1:8080
			api token secret
			api rate-limit -5
		}`},
		{"zero", `dynresolve {
			api listen 127.0.0.1:8080
			api token secret
			api rate-limit 0
		}`},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			c := caddy.NewTestController("dns", tc.input)
			_, err := parseConfig(c)
			if err == nil {
				t.Error("expected error for invalid rate-limit")
			}
		})
	}
}

func TestParseConfig_UnknownDirective(t *testing.T) {
	input := `dynresolve {
		api listen 127.0.0.1:8080
		api token secret
		unknown_option value
	}`
	c := caddy.NewTestController("dns", input)
	_, err := parseConfig(c)
	if err == nil {
		t.Fatal("expected error for unknown directive")
	}
}

func TestParseConfig_UnknownAPISubDirective(t *testing.T) {
	input := `dynresolve {
		api listen 127.0.0.1:8080
		api token secret
		api unknown value
	}`
	c := caddy.NewTestController("dns", input)
	_, err := parseConfig(c)
	if err == nil {
		t.Fatal("expected error for unknown api sub-directive")
	}
}

func TestParseConfig_ExtraArguments(t *testing.T) {
	input := `dynresolve extra_arg {
		api listen 127.0.0.1:8080
		api token secret
	}`
	c := caddy.NewTestController("dns", input)
	_, err := parseConfig(c)
	if err == nil {
		t.Fatal("expected error for extra arguments")
	}
}

func TestParseConfig_TokenFromEnvVar(t *testing.T) {
	t.Setenv("DYNRESOLVE_TEST_TOKEN", "env-secret-123")

	input := `dynresolve {
		api listen 127.0.0.1:8080
		api token $DYNRESOLVE_TEST_TOKEN
	}`
	c := caddy.NewTestController("dns", input)
	cfg, err := parseConfig(c)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.apiToken != "env-secret-123" {
		t.Errorf("expected env-secret-123, got %s", cfg.apiToken)
	}
}

func TestParseConfig_TokenFromEnvBraces(t *testing.T) {
	t.Setenv("DYNRESOLVE_TEST_TOKEN2", "brace-secret-456")

	input := `dynresolve {
		api listen 127.0.0.1:8080
		api token {env.DYNRESOLVE_TEST_TOKEN2}
	}`
	c := caddy.NewTestController("dns", input)
	cfg, err := parseConfig(c)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.apiToken != "brace-secret-456" {
		t.Errorf("expected brace-secret-456, got %s", cfg.apiToken)
	}
}

func TestParseConfig_TokenFromUnsetEnv(t *testing.T) {
	os.Unsetenv("DYNRESOLVE_UNSET_VAR")

	input := `dynresolve {
		api listen 127.0.0.1:8080
		api token $DYNRESOLVE_UNSET_VAR
	}`
	c := caddy.NewTestController("dns", input)
	_, err := parseConfig(c)
	if err == nil {
		t.Fatal("expected error for unset env var")
	}
}

func TestParseConfig_TLSMissingKey(t *testing.T) {
	input := `dynresolve {
		api listen 127.0.0.1:8080
		api token secret
		api tls /path/to/cert.pem
	}`
	c := caddy.NewTestController("dns", input)
	_, err := parseConfig(c)
	if err == nil {
		t.Fatal("expected error for TLS with missing key")
	}
}

func TestParseConfig_APIListenMissingArg(t *testing.T) {
	input := `dynresolve {
		api listen
		api token secret
	}`
	c := caddy.NewTestController("dns", input)
	_, err := parseConfig(c)
	if err == nil {
		t.Fatal("expected error for api listen without argument")
	}
}

func TestParseConfig_APITokenMissingArg(t *testing.T) {
	input := `dynresolve {
		api listen 127.0.0.1:8080
		api token
	}`
	c := caddy.NewTestController("dns", input)
	_, err := parseConfig(c)
	if err == nil {
		t.Fatal("expected error for api token without argument")
	}
}

func TestParseConfig_APIAllowMissingArg(t *testing.T) {
	input := `dynresolve {
		api listen 127.0.0.1:8080
		api token secret
		api allow
	}`
	c := caddy.NewTestController("dns", input)
	_, err := parseConfig(c)
	if err == nil {
		t.Fatal("expected error for api allow without argument")
	}
}

func TestParseConfig_APIAllowMultipleCIDRs(t *testing.T) {
	input := `dynresolve {
		api listen 127.0.0.1:8080
		api token secret
		api allow 127.0.0.0/8 10.0.0.0/8 192.168.0.0/16
	}`
	c := caddy.NewTestController("dns", input)
	cfg, err := parseConfig(c)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(cfg.apiAllowedCIDRs) != 3 {
		t.Errorf("expected 3 CIDRs, got %d", len(cfg.apiAllowedCIDRs))
	}
}

func TestDefaultConfig(t *testing.T) {
	cfg := defaultConfig()
	if cfg.ttl != 5 {
		t.Errorf("expected default TTL 5, got %d", cfg.ttl)
	}
	if cfg.cacheTTL != 100*time.Millisecond {
		t.Errorf("expected default cache 100ms, got %v", cfg.cacheTTL)
	}
	if cfg.apiRateLimit != 10 {
		t.Errorf("expected default rate-limit 10, got %f", cfg.apiRateLimit)
	}
	if cfg.fallbackIP != nil {
		t.Errorf("expected nil fallback IP, got %v", cfg.fallbackIP)
	}
}

func TestParseConfig_APIPersist(t *testing.T) {
	input := `dynresolve {
		api listen 127.0.0.1:8080
		api token secret
		api persist /var/lib/coredns/state.json
	}`
	c := caddy.NewTestController("dns", input)
	cfg, err := parseConfig(c)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.apiPersistPath != "/var/lib/coredns/state.json" {
		t.Errorf("expected persist path, got %s", cfg.apiPersistPath)
	}
}

func TestParseConfig_APIPersistMissingArg(t *testing.T) {
	input := `dynresolve {
		api listen 127.0.0.1:8080
		api token secret
		api persist
	}`
	c := caddy.NewTestController("dns", input)
	_, err := parseConfig(c)
	if err == nil {
		t.Fatal("expected error for api persist without argument")
	}
}

func TestParseConfig_CacheZeroDuration(t *testing.T) {
	input := `dynresolve {
		api listen 127.0.0.1:8080
		api token secret
		cache 0s
	}`
	c := caddy.NewTestController("dns", input)
	_, err := parseConfig(c)
	if err == nil {
		t.Fatal("expected error for zero cache duration")
	}
}

func TestParseConfig_CacheNegativeDuration(t *testing.T) {
	input := `dynresolve {
		api listen 127.0.0.1:8080
		api token secret
		cache -100ms
	}`
	c := caddy.NewTestController("dns", input)
	_, err := parseConfig(c)
	if err == nil {
		t.Fatal("expected error for negative cache duration")
	}
}
