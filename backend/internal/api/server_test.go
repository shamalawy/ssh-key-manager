package api

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/shamalawy/ssh-key-manager/backend/internal/authz"
	"github.com/shamalawy/ssh-key-manager/backend/internal/service"
	"github.com/shamalawy/ssh-key-manager/backend/internal/vault"
)

// clientIP feeds an inet column, so a malformed result fails the audit insert
// and takes the whole request with it. IPv6 is the case that bites: a naive
// split on ":" turns "[::1]:54321" into "[".
func TestClientIP(t *testing.T) {
	proxyCIDRs := []netip.Prefix{
		netip.MustParsePrefix("10.0.0.0/8"),
		netip.MustParsePrefix("::1/128"),
	}

	tests := []struct {
		name       string
		trusted    []netip.Prefix
		remoteAddr string
		forwarded  string
		want       string
	}{
		{"ipv4", nil, "192.0.2.10:54321", "", "192.0.2.10"},
		{"ipv6 loopback", nil, "[::1]:54321", "", "::1"},
		{"ipv6 full", nil, "[2001:db8::8a2e:370:7334]:443", "", "2001:db8::8a2e:370:7334"},
		{"no port", nil, "192.0.2.10", "", "192.0.2.10"},
		{"no trusted proxies ignores xff", nil, "10.0.0.1:1234", "203.0.113.5", "10.0.0.1"},
		{"untrusted peer ignores xff", proxyCIDRs, "198.51.100.9:1234", "203.0.113.5", "198.51.100.9"},
		{"trusted proxy single xff", proxyCIDRs, "10.0.0.1:1234", "203.0.113.5", "203.0.113.5"},
		{"trusted proxy anti-spoof picks rightmost untrusted", proxyCIDRs, "10.0.0.1:1234", "1.2.3.4, 203.0.113.5", "203.0.113.5"},
		{"trusted proxy multi-hop chain", proxyCIDRs, "10.0.0.1:1234", "203.0.113.5, 10.0.0.2", "203.0.113.5"},
		{"trusted ipv6 loopback proxy", proxyCIDRs, "[::1]:1234", "  203.0.113.5  ", "203.0.113.5"},
		{"malformed xff falls back to peer", proxyCIDRs, "10.0.0.1:1234", "not-an-ip", "10.0.0.1"},
		{"empty forwarded falls back", proxyCIDRs, "192.0.2.10:80", "", "192.0.2.10"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			s := &Server{TrustedProxies: tc.trusted}
			r := &http.Request{RemoteAddr: tc.remoteAddr, Header: http.Header{}}
			if tc.forwarded != "" {
				r.Header.Set("X-Forwarded-For", tc.forwarded)
			}
			if got := s.clientIP(r); got != tc.want {
				t.Errorf("clientIP(%q, fwd=%q) = %q, want %q", tc.remoteAddr, tc.forwarded, got, tc.want)
			}
		})
	}
}

func TestIsSecureRequest(t *testing.T) {
	trusted := []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}

	tests := []struct {
		name       string
		server     *Server
		remoteAddr string
		proto      string
		hasTLS     bool
		want       bool
	}{
		{"plain http", &Server{}, "192.0.2.1:1234", "", false, false},
		{"direct tls", &Server{}, "192.0.2.1:1234", "", true, true},
		{"https public url", &Server{PublicURL: "https://skm.example.com"}, "192.0.2.1:1234", "", false, true},
		{"untrusted proxy xfp https ignored", &Server{TrustedProxies: trusted}, "198.51.100.2:1234", "https", false, false},
		{"trusted proxy xfp https", &Server{TrustedProxies: trusted}, "10.0.0.5:1234", "https", false, true},
		{"trusted proxy xfp http", &Server{TrustedProxies: trusted}, "10.0.0.5:1234", "http", false, false},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r := &http.Request{RemoteAddr: tc.remoteAddr, Header: http.Header{}}
			if tc.hasTLS {
				r.TLS = &tls.ConnectionState{}
			}
			if tc.proto != "" {
				r.Header.Set("X-Forwarded-Proto", tc.proto)
			}
			if got := tc.server.isSecureRequest(r); got != tc.want {
				t.Errorf("isSecureRequest() = %v, want %v", got, tc.want)
			}
		})
	}
}

type fakeDBPing struct{ err error }

func (f fakeDBPing) Ping(context.Context) error { return f.err }

func TestHandleReady(t *testing.T) {
	unsealed := vault.New()
	if err := unsealed.Unseal(1, make([]byte, vault.KeyLen)); err != nil {
		t.Fatal(err)
	}
	sealed := vault.New()

	tests := []struct {
		name       string
		dbErr      error
		vault      *vault.Vault
		wantCode   int
		wantStatus string
		wantDBOK   bool
		wantSealed bool
	}{
		{"ready", nil, unsealed, http.StatusOK, "ready", true, false},
		{"db unreachable", errors.New("connection refused"), unsealed, http.StatusServiceUnavailable, "database_unavailable", false, false},
		{"vault sealed", nil, sealed, http.StatusServiceUnavailable, "sealed", true, true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			s := &Server{DB: fakeDBPing{err: tc.dbErr}, Vault: tc.vault}
			rec := httptest.NewRecorder()
			s.handleReady(rec, httptest.NewRequest(http.MethodGet, "/readyz", nil))

			if rec.Code != tc.wantCode {
				t.Fatalf("status code = %d, want %d", rec.Code, tc.wantCode)
			}
			var body struct {
				Status      string `json:"status"`
				DatabaseOK  bool   `json:"database_ok"`
				VaultSealed bool   `json:"vault_sealed"`
			}
			if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
				t.Fatal(err)
			}
			if body.Status != tc.wantStatus || body.DatabaseOK != tc.wantDBOK || body.VaultSealed != tc.wantSealed {
				t.Errorf("body = %+v, want status=%q db=%v sealed=%v", body, tc.wantStatus, tc.wantDBOK, tc.wantSealed)
			}
		})
	}
}

func TestHandlePreviewScheduleRequiresRotationRead(t *testing.T) {
	s := &Server{}

	deniedSubj := authz.NewSubject(uuid.New(), uuid.New(), "no-rot", []authz.Permission{authz.PermKeyRead}, nil, nil)
	req := httptest.NewRequest(http.MethodGet, "/api/v1/rotation-policies/preview?expr=0+2+*+*+*", nil)
	req = req.WithContext(context.WithValue(req.Context(), subjectKey, deniedSubj))
	rec := httptest.NewRecorder()
	s.handlePreviewSchedule(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("missing rotation.read returned %d, want 403", rec.Code)
	}

	allowedSubj := authz.NewSubject(uuid.New(), uuid.New(), "rot-reader", []authz.Permission{authz.PermRotationRead}, nil, nil)
	req2 := httptest.NewRequest(http.MethodGet, "/api/v1/rotation-policies/preview?expr=0+2+*+*+*", nil)
	req2 = req2.WithContext(context.WithValue(req2.Context(), subjectKey, allowedSubj))
	rec2 := httptest.NewRecorder()
	s.handlePreviewSchedule(rec2, req2)
	if rec2.Code != http.StatusOK {
		t.Fatalf("with rotation.read returned %d, want 200: %s", rec2.Code, rec2.Body.String())
	}
}

func TestBearerToken(t *testing.T) {
	tests := []struct {
		name   string
		header string
		cookie string
		want   string
	}{
		{"bearer header", "Bearer abc123", "", "abc123"},
		{"bearer with spaces", "Bearer   abc123  ", "", "abc123"},
		{"cookie fallback", "", "cookie-token", "cookie-token"},
		{"header wins over cookie", "Bearer header-token", "cookie-token", "header-token"},
		{"no credentials", "", "", ""},
		{"wrong scheme is ignored", "Basic dXNlcjpwYXNz", "", ""},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r := &http.Request{Header: http.Header{}}
			if tc.header != "" {
				r.Header.Set("Authorization", tc.header)
			}
			if tc.cookie != "" {
				r.AddCookie(&http.Cookie{Name: "skm_session", Value: tc.cookie})
			}
			if got := bearerToken(r); got != tc.want {
				t.Errorf("bearerToken() = %q, want %q", got, tc.want)
			}
		})
	}
}

// The event stream has to work through the *whole* middleware chain, not just
// when the handler is called directly. It did not: the logging middleware's
// response wrapper did not implement http.Flusher, so the handler's type
// assertion failed and every stream returned 500. Nothing caught it until the
// interface was opened in a browser.
func TestStatusRecorderForwardsFlush(t *testing.T) {
	rec := httptest.NewRecorder()
	wrapped := &statusRecorder{ResponseWriter: rec}

	if _, ok := any(wrapped).(http.Flusher); !ok {
		t.Fatal("statusRecorder does not implement http.Flusher; the event stream cannot work behind it")
	}

	// Unwrap is what lets http.ResponseController reach the real writer, which
	// is how a streaming handler clears its write deadline.
	unwrapper, ok := any(wrapped).(interface{ Unwrap() http.ResponseWriter })
	if !ok {
		t.Fatal("statusRecorder does not implement Unwrap; ResponseController cannot reach the real writer")
	}
	if unwrapper.Unwrap() != http.ResponseWriter(rec) {
		t.Error("Unwrap did not return the underlying writer")
	}

	// Flushing must reach the recorder rather than panicking or silently
	// dropping.
	if _, err := wrapped.Write([]byte("data: hello\n\n")); err != nil {
		t.Fatalf("Write: %v", err)
	}
	wrapped.Flush()

	if !rec.Flushed {
		t.Error("Flush did not reach the underlying writer")
	}
	if got := rec.Body.String(); got != "data: hello\n\n" {
		t.Errorf("body = %q", got)
	}
}

// A must-change-password session is a session that can do one thing. The list
// of exceptions is short on purpose; anything added to it is a way to use the
// application with a password somebody else chose.
func TestAllowedBeforePasswordChange(t *testing.T) {
	allowed := []string{
		"GET /api/v1/auth/me",
		"POST /api/v1/auth/logout",
		"POST /api/v1/auth/password",
	}
	blocked := []string{
		"GET /api/v1/keys",
		"POST /api/v1/keys",
		"GET /api/v1/dashboard",
		"POST /api/v1/auth/step-up",
		"POST /api/v1/auth/totp/enrol",
		"GET /api/v1/auth/password",
		"POST /api/v1/users/abc/password",
	}
	for _, key := range allowed {
		method, path, _ := strings.Cut(key, " ")
		if !allowedBeforePasswordChange(method, path) {
			t.Errorf("%s should be allowed before a password change", key)
		}
	}
	for _, key := range blocked {
		method, path, _ := strings.Cut(key, " ")
		if allowedBeforePasswordChange(method, path) {
			t.Errorf("%s should be blocked before a password change", key)
		}
	}
}

func TestHandleCreateConsumerValidatesDestination(t *testing.T) {
	s := &Server{}
	keyID := uuid.New()

	// Unprivileged user without key.reveal is rejected before URL validation.
	noReveal := authz.NewSubject(uuid.New(), uuid.New(), "writer", []authz.Permission{authz.PermKeyWrite}, nil, nil)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/consumers", strings.NewReader(`{
		"name":"hook","kind":"webhook","key_id":"`+keyID.String()+`",
		"config":{"url":"https://127.0.0.1/hook"}
	}`))
	req = req.WithContext(context.WithValue(req.Context(), subjectKey, noReveal))
	rec := httptest.NewRecorder()
	s.handleCreateConsumer(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("missing key.reveal returned %d, want 403", rec.Code)
	}

	// Privileged user hits save-time URL validation.
	revealer := authz.NewSubject(uuid.New(), uuid.New(), "admin", []authz.Permission{authz.PermKeyReveal}, nil, nil)
	cases := []struct {
		name     string
		body     string
		wantCode int
		wantSlug string
	}{
		{
			name:     "webhook loopback blocked",
			body:     `{"name":"h1","kind":"webhook","key_id":"` + keyID.String() + `","config":{"url":"https://127.0.0.1/hook"}}`,
			wantCode: http.StatusBadRequest,
			wantSlug: "blocked_address",
		},
		{
			name:     "vault metadata blocked",
			body:     `{"name":"v1","kind":"vault_kv","key_id":"` + keyID.String() + `","config":{"address":"https://169.254.169.254/v1"}}`,
			wantCode: http.StatusBadRequest,
			wantSlug: "blocked_address",
		},
		{
			name:     "k8s private ip blocked",
			body:     `{"name":"k1","kind":"kubernetes_secret","key_id":"` + keyID.String() + `","config":{"api_server":"https://10.0.0.5:6443"}}`,
			wantCode: http.StatusBadRequest,
			wantSlug: "blocked_address",
		},
		{
			name:     "vault http without allow_insecure rejected",
			body:     `{"name":"v2","kind":"vault_kv","key_id":"` + keyID.String() + `","config":{"address":"http://vault.example.com:8200"}}`,
			wantCode: http.StatusBadRequest,
			wantSlug: "invalid_consumer",
		},
		{
			name:     "k8s missing api_server rejected",
			body:     `{"name":"k2","kind":"kubernetes_secret","key_id":"` + keyID.String() + `","config":{"namespace":"default"}}`,
			wantCode: http.StatusBadRequest,
			wantSlug: "invalid_consumer",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodPost, "/api/v1/consumers", strings.NewReader(tc.body))
			r = r.WithContext(context.WithValue(r.Context(), subjectKey, revealer))
			w := httptest.NewRecorder()
			s.handleCreateConsumer(w, r)

			if w.Code != tc.wantCode {
				t.Fatalf("status = %d, want %d: %s", w.Code, tc.wantCode, w.Body.String())
			}
			var errBody ErrorBody
			if err := json.Unmarshal(w.Body.Bytes(), &errBody); err != nil {
				t.Fatalf("unmarshal error body: %v", err)
			}
			if errBody.Code != tc.wantSlug {
				t.Errorf("error code = %q, want %q (body: %s)", errBody.Code, tc.wantSlug, w.Body.String())
			}
		})
	}
}

func TestHandleSchedulerStatusPermission(t *testing.T) {
	s := &Server{}

	// Zero-permission subject is denied (403).
	emptySub := authz.NewSubject(uuid.New(), uuid.New(), "nobody", nil, nil, nil)
	rDenied := httptest.NewRequest(http.MethodGet, "/api/v1/status", nil)
	rDenied = rDenied.WithContext(context.WithValue(rDenied.Context(), subjectKey, emptySub))
	wDenied := httptest.NewRecorder()
	s.handleSchedulerStatus(wDenied, rDenied)
	if wDenied.Code != http.StatusForbidden {
		t.Fatalf("status without job.read = %d, want 403", wDenied.Code)
	}

	// job.read without settings.read is allowed (200), matching routetable.go.
	viewer := authz.NewSubject(uuid.New(), uuid.New(), "viewer", []authz.Permission{authz.PermJobRead}, nil, nil)
	rAllowed := httptest.NewRequest(http.MethodGet, "/api/v1/status", nil)
	rAllowed = rAllowed.WithContext(context.WithValue(rAllowed.Context(), subjectKey, viewer))
	wAllowed := httptest.NewRecorder()
	s.handleSchedulerStatus(wAllowed, rAllowed)
	if wAllowed.Code != http.StatusOK {
		t.Fatalf("status with job.read = %d, want 200: %s", wAllowed.Code, wAllowed.Body.String())
	}
}

func withSubj(r *http.Request, perms ...authz.Permission) *http.Request {
	subj := authz.NewSubject(uuid.New(), uuid.New(), "tester", perms, nil, nil)
	return r.WithContext(context.WithValue(r.Context(), subjectKey, subj))
}

func withID(r *http.Request, key, val string) *http.Request {
	r.SetPathValue(key, val)
	return r
}

func TestHandleUpdateCredentialValidation(t *testing.T) {
	s := &Server{}
	id := uuid.New().String()

	// Permission denied without credential.write
	req := withSubj(withID(httptest.NewRequest(http.MethodPatch, "/api/v1/credentials/"+id,
		strings.NewReader(`{"name":"x"}`)), "id", id), authz.PermCredentialRead)
	w := httptest.NewRecorder()
	s.handleUpdateCredential(w, req)
	if w.Code != http.StatusForbidden {
		t.Fatalf("missing credential.write returned %d, want 403", w.Code)
	}

	// Conflicting secret + key_id rejected
	keyID := uuid.New().String()
	req2 := withSubj(withID(httptest.NewRequest(http.MethodPatch, "/api/v1/credentials/"+id,
		strings.NewReader(`{"secret":"abc","key_id":"`+keyID+`"}`)), "id", id), authz.PermCredentialWrite)
	w2 := httptest.NewRecorder()
	s.handleUpdateCredential(w2, req2)
	if w2.Code != http.StatusBadRequest {
		t.Fatalf("secret+key_id returned %d, want 400: %s", w2.Code, w2.Body.String())
	}
}

func TestHandleUpdateConsumerRequiresKeyReveal(t *testing.T) {
	s := &Server{}
	id := uuid.New().String()

	req := withSubj(withID(httptest.NewRequest(http.MethodPatch, "/api/v1/consumers/"+id,
		strings.NewReader(`{"name":"new-name"}`)), "id", id), authz.PermKeyWrite)
	w := httptest.NewRecorder()
	s.handleUpdateConsumer(w, req)
	if w.Code != http.StatusForbidden {
		t.Fatalf("missing key.reveal returned %d, want 403", w.Code)
	}
}

func TestHandleUpdatePolicyRequiresRotationWrite(t *testing.T) {
	s := &Server{}
	id := uuid.New().String()

	req := withSubj(withID(httptest.NewRequest(http.MethodPatch, "/api/v1/rotation-policies/"+id,
		strings.NewReader(`{"enabled":false}`)), "id", id), authz.PermRotationRead)
	w := httptest.NewRecorder()
	s.handleUpdatePolicy(w, req)
	if w.Code != http.StatusForbidden {
		t.Fatalf("missing rotation.write returned %d, want 403", w.Code)
	}
}

func TestHandleAuditDateAndExportValidation(t *testing.T) {
	s := &Server{}

	reqBadSince := withSubj(httptest.NewRequest(http.MethodGet, "/api/v1/audit?since=not-a-date", nil), authz.PermAuditRead)
	w := httptest.NewRecorder()
	s.handleListAudit(w, reqBadSince)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("invalid since returned %d, want 400", w.Code)
	}

	reqDeniedExport := withSubj(httptest.NewRequest(http.MethodGet, "/api/v1/audit/export?format=csv", nil), authz.PermAuditRead)
	w2 := httptest.NewRecorder()
	s.handleExportAudit(w2, reqDeniedExport)
	if w2.Code != http.StatusForbidden {
		t.Fatalf("export without audit.export returned %d, want 403", w2.Code)
	}

	reqBadFmt := withSubj(httptest.NewRequest(http.MethodGet, "/api/v1/audit/export?format=xml", nil), authz.PermAuditExport)
	w3 := httptest.NewRecorder()
	s.handleExportAudit(w3, reqBadFmt)
	if w3.Code != http.StatusBadRequest {
		t.Fatalf("invalid format returned %d, want 400", w3.Code)
	}

	for _, unsafe := range []string{"=CMD()", "+SUM(1,2)", "-1+1", "@eval", "\tfoo"} {
		if got := csvSafe(unsafe); !strings.HasPrefix(got, "'") {
			t.Errorf("csvSafe(%q) = %q, expected leading apostrophe", unsafe, got)
		}
	}
	if got := csvSafe("alice"); got != "alice" {
		t.Errorf("csvSafe(alice) = %q, want alice", got)
	}
}

func TestWebhookHeaderValidationAndTestPermission(t *testing.T) {
	s := &Server{}
	id := uuid.New().String()

	reqBadHdr := withSubj(httptest.NewRequest(http.MethodPost, "/api/v1/webhooks",
		strings.NewReader(`{"name":"h","url":"https://example.com","headers":{"X-Bad\r\n":"v"}}`)),
		authz.PermWebhookWrite)
	w := httptest.NewRecorder()
	s.handleCreateWebhook(w, reqBadHdr)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("CRLF header returned %d, want 400: %s", w.Code, w.Body.String())
	}

	reqTestDenied := withSubj(withID(httptest.NewRequest(http.MethodPost, "/api/v1/webhooks/"+id+"/test", nil), "id", id),
		authz.PermWebhookRead)
	w2 := httptest.NewRecorder()
	s.handleTestWebhook(w2, reqTestDenied)
	if w2.Code != http.StatusForbidden {
		t.Fatalf("test webhook without webhook.write returned %d, want 403", w2.Code)
	}
}

func TestHandleRetryJobRequiresJobWrite(t *testing.T) {
	s := &Server{}
	id := uuid.New().String()

	req := withSubj(withID(httptest.NewRequest(http.MethodPost, "/api/v1/jobs/"+id+"/retry", nil), "id", id),
		authz.PermJobRead)
	w := httptest.NewRecorder()
	s.handleRetryJob(w, req)
	if w.Code != http.StatusForbidden {
		t.Fatalf("retry without job.write returned %d, want 403", w.Code)
	}
}

func TestConnectorsAndAlgorithmsPermissions(t *testing.T) {
	s := &Server{}

	w1 := httptest.NewRecorder()
	s.handleListConnectors(w1, withSubj(httptest.NewRequest(http.MethodGet, "/api/v1/connectors", nil), authz.PermKeyRead))
	if w1.Code != http.StatusForbidden {
		t.Fatalf("GET /connectors without target.read = %d, want 403", w1.Code)
	}

	w2 := httptest.NewRecorder()
	s.handleListConnectors(w2, withSubj(httptest.NewRequest(http.MethodGet, "/api/v1/connectors", nil), authz.PermTargetRead))
	if w2.Code != http.StatusOK {
		t.Fatalf("GET /connectors with target.read = %d, want 200", w2.Code)
	}

	w3 := httptest.NewRecorder()
	s.handleListAlgorithms(w3, withSubj(httptest.NewRequest(http.MethodGet, "/api/v1/keys/algorithms", nil), authz.PermTargetRead))
	if w3.Code != http.StatusForbidden {
		t.Fatalf("GET /keys/algorithms without key.read = %d, want 403", w3.Code)
	}

	w4 := httptest.NewRecorder()
	s.handleListAlgorithms(w4, withSubj(httptest.NewRequest(http.MethodGet, "/api/v1/keys/algorithms", nil), authz.PermKeyRead))
	if w4.Code != http.StatusOK || !strings.Contains(w4.Body.String(), "ed25519") {
		t.Fatalf("GET /keys/algorithms with key.read = %d body=%s", w4.Code, w4.Body.String())
	}
}

func TestWriteErrorMapsInvalidBackupPath(t *testing.T) {
	w := httptest.NewRecorder()
	writeError(w, service.ErrInvalidBackupPath)
	if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "invalid_backup_path") {
		t.Fatalf("writeError(ErrInvalidBackupPath) = %d body=%s", w.Code, w.Body.String())
	}
}
