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
