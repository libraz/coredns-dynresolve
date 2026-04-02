// SPDX-License-Identifier: Apache-2.0

package dynresolve

import (
	"context"
	"crypto/subtle"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/miekg/dns"
	"golang.org/x/time/rate"
)

const (
	maxBodySingle = 1 << 20  // 1 MB for single service PUT
	maxBodyBulk   = 10 << 20 // 10 MB for bulk state PUT
	shutdownGrace = 5 * time.Second
)

// apiConfig holds the configuration for the REST API server.
type apiConfig struct {
	listenAddr  string
	token       string
	allowedNets []*net.IPNet
	rateLimit   rate.Limit
	tlsCert     string
	tlsKey      string
	zone        string // FQDN with trailing dot (e.g., "service.local.")
}

// APIServer provides an HTTP REST API for reading and writing DNS state.
type APIServer struct {
	store       *StateStore
	server      *http.Server
	limiter     *rate.Limiter
	token       string
	allowedNets []*net.IPNet
	tlsCert     string
	tlsKey      string
	zone        string // FQDN with trailing dot
	ln          net.Listener
}

// NewAPIServer creates a new API server with the given configuration.
func NewAPIServer(cfg apiConfig, store *StateStore) *APIServer {
	s := &APIServer{
		store:       store,
		token:       cfg.token,
		allowedNets: cfg.allowedNets,
		limiter:     rate.NewLimiter(cfg.rateLimit, int(cfg.rateLimit)),
		tlsCert:     cfg.tlsCert,
		tlsKey:      cfg.tlsKey,
		zone:        cfg.zone,
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/services", s.handleListServices)
	mux.HandleFunc("GET /v1/services/{name}", s.handleGetService)
	mux.HandleFunc("PUT /v1/services/{name}", s.handlePutService)
	mux.HandleFunc("DELETE /v1/services/{name}", s.handleDeleteService)
	mux.HandleFunc("POST /v1/services/{name}/records", s.handleAddRecords)
	mux.HandleFunc("DELETE /v1/services/{name}/records", s.handleRemoveRecords)
	mux.HandleFunc("PUT /v1/state", s.handlePutState)

	s.server = &http.Server{
		Addr:         cfg.listenAddr,
		Handler:      s.ipRestrict(s.authenticate(s.rateLimitWrites(mux))),
		ReadTimeout:  5 * time.Second,
		WriteTimeout: 5 * time.Second,
		IdleTimeout:  5 * time.Second,
	}

	return s
}

// Start binds the listener and begins serving.
// Bind errors are returned (fatal). Serve errors are logged (non-fatal).
func (s *APIServer) Start() error {
	var (
		ln  net.Listener
		err error
	)

	if s.tlsCert != "" {
		cert, loadErr := tls.LoadX509KeyPair(s.tlsCert, s.tlsKey)
		if loadErr != nil {
			return fmt.Errorf("API TLS: %w", loadErr)
		}
		tlsCfg := &tls.Config{
			Certificates: []tls.Certificate{cert},
			MinVersion:   tls.VersionTLS12,
		}
		ln, err = tls.Listen("tcp", s.server.Addr, tlsCfg)
	} else {
		ln, err = net.Listen("tcp", s.server.Addr)
	}

	if err != nil {
		return fmt.Errorf("API listen on %s: %w", s.server.Addr, err)
	}
	s.ln = ln

	proto := "http"
	if s.tlsCert != "" {
		proto = "https"
	}

	go func() {
		if err := s.server.Serve(ln); err != nil && err != http.ErrServerClosed {
			log.Errorf("API server error: %v", err)
		}
	}()
	log.Infof("API server listening on %s://%s", proto, ln.Addr())
	return nil
}

// Stop gracefully shuts down the API server.
func (s *APIServer) Stop() error {
	ctx, cancel := context.WithTimeout(context.Background(), shutdownGrace)
	defer cancel()
	return s.server.Shutdown(ctx)
}

// --- Middleware ---

func (s *APIServer) ipRestrict(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if len(s.allowedNets) == 0 {
			next.ServeHTTP(w, r)
			return
		}

		host, _, err := net.SplitHostPort(r.RemoteAddr)
		if err != nil {
			writeJSONError(w, http.StatusForbidden, "cannot parse remote address")
			return
		}

		ip := net.ParseIP(host)
		if ip == nil {
			writeJSONError(w, http.StatusForbidden, "cannot parse remote IP")
			return
		}

		for _, cidr := range s.allowedNets {
			if cidr.Contains(ip) {
				next.ServeHTTP(w, r)
				return
			}
		}

		log.Warningf("API access denied from %s", r.RemoteAddr)
		writeJSONError(w, http.StatusForbidden, "access denied")
	})
}

func (s *APIServer) authenticate(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s.token == "" {
			next.ServeHTTP(w, r)
			return
		}

		auth := r.Header.Get("Authorization")
		if auth == "" {
			writeJSONError(w, http.StatusUnauthorized, "authorization required")
			return
		}

		const prefix = "Bearer "
		if !strings.HasPrefix(auth, prefix) {
			writeJSONError(w, http.StatusUnauthorized, "invalid token")
			return
		}

		provided := auth[len(prefix):]
		if subtle.ConstantTimeCompare([]byte(provided), []byte(s.token)) != 1 {
			log.Warningf("API authentication failure from %s", r.RemoteAddr)
			writeJSONError(w, http.StatusUnauthorized, "invalid token")
			return
		}

		next.ServeHTTP(w, r)
	})
}

func (s *APIServer) rateLimitWrites(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPut || r.Method == http.MethodDelete || r.Method == http.MethodPost {
			if !s.limiter.Allow() {
				log.Warningf("API rate limit exceeded from %s", r.RemoteAddr)
				writeJSONError(w, http.StatusTooManyRequests, "rate limit exceeded")
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

// --- Zone and name helpers ---

// inZone checks whether the given FQDN belongs to the configured zone.
// Returns true if no zone restriction is configured.
func (s *APIServer) inZone(fqdn string) bool {
	if s.zone == "" {
		return true
	}
	return dns.IsSubDomain(s.zone, fqdn)
}

// toFQDN converts a short name (e.g., "valkey") to an FQDN (e.g., "valkey.service.local.").
// If no zone is configured, falls back to normalizeName.
func (s *APIServer) toFQDN(shortName string) string {
	shortName = strings.ToLower(strings.TrimSpace(shortName))
	if s.zone == "" {
		return normalizeName(shortName)
	}
	// Strip zone suffix if already present (accept both short and full names).
	zoneDotless := strings.TrimSuffix(s.zone, ".")
	shortName = strings.TrimSuffix(shortName, ".")
	shortName = strings.TrimSuffix(shortName, "."+zoneDotless)
	return shortName + "." + s.zone
}

// toShortName strips the zone suffix from an FQDN, returning the short name.
func (s *APIServer) toShortName(fqdn string) string {
	if s.zone == "" {
		return strings.TrimSuffix(fqdn, ".")
	}
	return strings.TrimSuffix(strings.TrimSuffix(fqdn, "."+s.zone), ".")
}

// --- Handlers ---

func (s *APIServer) handleListServices(w http.ResponseWriter, _ *http.Request) {
	services := s.store.GetAll()
	resp := statePayload{
		Zone:     strings.TrimSuffix(s.zone, "."),
		Services: make(map[string]serviceEntry, len(services)),
	}
	for name, rs := range services {
		shortName := s.toShortName(name)
		resp.Services[shortName] = serviceEntry{
			Type:    "A",
			Records: rs.Records,
			TTL:     rs.TTL,
		}
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *APIServer) handleGetService(w http.ResponseWriter, r *http.Request) {
	fqdn := s.toFQDN(r.PathValue("name"))
	rs, ok := s.store.Get(fqdn)
	if !ok {
		writeJSONError(w, http.StatusNotFound, "service not found")
		return
	}

	writeJSON(w, http.StatusOK, apiServiceResponse{
		Name:    s.toShortName(fqdn),
		FQDN:    strings.TrimSuffix(fqdn, "."),
		Type:    "A",
		Records: rs.Records,
		TTL:     rs.TTL,
	})
}

func (s *APIServer) handlePutService(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBodySingle))
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "request body too large")
		return
	}

	var req apiServiceRequest
	if err := json.Unmarshal(body, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, fmt.Sprintf("invalid JSON: %v", err))
		return
	}

	name := r.PathValue("name")
	entry := serviceEntry(req)
	rs, err := validateServiceEntry(name, entry)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}

	fqdn := s.toFQDN(name)
	if !s.inZone(fqdn) {
		writeJSONError(w, http.StatusBadRequest, fmt.Sprintf("name %q is outside the configured zone", name))
		return
	}
	s.store.Put(fqdn, rs)

	log.Infof("API PUT %s records=%v from %s", fqdn, rs.Records, r.RemoteAddr)

	writeJSON(w, http.StatusOK, apiServiceResponse{
		Name:    s.toShortName(fqdn),
		FQDN:    strings.TrimSuffix(fqdn, "."),
		Type:    "A",
		Records: rs.Records,
		TTL:     rs.TTL,
	})
}

func (s *APIServer) handleDeleteService(w http.ResponseWriter, r *http.Request) {
	fqdn := s.toFQDN(r.PathValue("name"))
	if !s.inZone(fqdn) {
		writeJSONError(w, http.StatusBadRequest, fmt.Sprintf("name %q is outside the configured zone", r.PathValue("name")))
		return
	}
	ok := s.store.Delete(fqdn)
	if !ok {
		writeJSONError(w, http.StatusNotFound, "service not found")
		return
	}

	log.Infof("API DELETE %s from %s", fqdn, r.RemoteAddr)

	w.WriteHeader(http.StatusNoContent)
}

func (s *APIServer) handleAddRecords(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBodySingle))
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "request body too large")
		return
	}

	var req apiRecordsRequest
	if err := json.Unmarshal(body, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, fmt.Sprintf("invalid JSON: %v", err))
		return
	}

	if len(req.Records) == 0 {
		writeJSONError(w, http.StatusBadRequest, "records must not be empty")
		return
	}

	var validated []string
	for _, r := range req.Records {
		ip := net.ParseIP(r)
		if ip == nil || ip.To4() == nil {
			writeJSONError(w, http.StatusBadRequest, fmt.Sprintf("invalid IPv4 address %q", r))
			return
		}
		validated = append(validated, ip.To4().String())
	}

	name := r.PathValue("name")
	fqdn := s.toFQDN(name)
	if !s.inZone(fqdn) {
		writeJSONError(w, http.StatusBadRequest, fmt.Sprintf("name %q is outside the configured zone", name))
		return
	}
	rs := s.store.AddRecords(fqdn, validated, req.TTL)

	log.Infof("API POST %s/records added=%v from %s", fqdn, validated, r.RemoteAddr)

	writeJSON(w, http.StatusOK, apiServiceResponse{
		Name:    s.toShortName(fqdn),
		FQDN:    strings.TrimSuffix(fqdn, "."),
		Type:    "A",
		Records: rs.Records,
		TTL:     rs.TTL,
	})
}

func (s *APIServer) handleRemoveRecords(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBodySingle))
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "request body too large")
		return
	}

	var req apiRecordsRequest
	if err := json.Unmarshal(body, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, fmt.Sprintf("invalid JSON: %v", err))
		return
	}

	if len(req.Records) == 0 {
		writeJSONError(w, http.StatusBadRequest, "records must not be empty")
		return
	}

	name := r.PathValue("name")
	fqdn := s.toFQDN(name)
	if !s.inZone(fqdn) {
		writeJSONError(w, http.StatusBadRequest, fmt.Sprintf("name %q is outside the configured zone", name))
		return
	}
	rs, found, deleted := s.store.RemoveRecords(fqdn, req.Records)

	if !found {
		writeJSONError(w, http.StatusNotFound, "service not found")
		return
	}

	log.Infof("API DELETE %s/records removed=%v from %s", fqdn, req.Records, r.RemoteAddr)

	if deleted {
		w.WriteHeader(http.StatusNoContent)
		return
	}

	writeJSON(w, http.StatusOK, apiServiceResponse{
		Name:    s.toShortName(fqdn),
		FQDN:    strings.TrimSuffix(fqdn, "."),
		Type:    "A",
		Records: rs.Records,
		TTL:     rs.TTL,
	})
}

func (s *APIServer) handlePutState(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBodyBulk))
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "request body too large")
		return
	}

	var state statePayload
	if err := json.Unmarshal(body, &state); err != nil {
		writeJSONError(w, http.StatusBadRequest, fmt.Sprintf("invalid JSON: %v", err))
		return
	}

	services := make(map[string]RecordSet, len(state.Services))
	for name, entry := range state.Services {
		rs, err := validateServiceEntry(name, entry)
		if err != nil {
			writeJSONError(w, http.StatusBadRequest, err.Error())
			return
		}
		fqdn := s.toFQDN(name)
		if !s.inZone(fqdn) {
			writeJSONError(w, http.StatusBadRequest, fmt.Sprintf("name %q is outside the configured zone", name))
			return
		}
		services[fqdn] = rs
	}

	s.store.ReplaceAll(services)

	log.Infof("API PUT /v1/state count=%d from %s", len(services), r.RemoteAddr)

	writeJSON(w, http.StatusOK, map[string]any{
		"zone":  strings.TrimSuffix(s.zone, "."),
		"count": len(services),
	})
}

// --- JSON types ---

// apiRecordsRequest is the request body for POST/DELETE /v1/services/{name}/records.
type apiRecordsRequest struct {
	Records []string `json:"records"`
	TTL     uint32   `json:"ttl,omitempty"` // only used for POST (add)
}

// apiServiceRequest is the request body for PUT /v1/services/{name}.
type apiServiceRequest struct {
	Type    string   `json:"type"`
	Records []string `json:"records"`
	TTL     uint32   `json:"ttl"`
}

// apiServiceResponse is the response body for service endpoints.
type apiServiceResponse struct {
	Name    string   `json:"name"`
	FQDN    string   `json:"fqdn"`
	Type    string   `json:"type"`
	Records []string `json:"records"`
	TTL     uint32   `json:"ttl"`
}

// apiErrorResponse is the response body for error responses.
type apiErrorResponse struct {
	Error string `json:"error"`
}

// writeJSON encodes v as JSON and writes it to w with the given status code.
func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v) //nolint:errcheck
}

// writeJSONError writes a JSON error response.
func writeJSONError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, apiErrorResponse{Error: msg})
}
