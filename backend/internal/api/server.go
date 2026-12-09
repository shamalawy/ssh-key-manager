package api

import (
	"context"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"github.com/shamalawy/ssh-key-manager/backend/internal/audit"
	"github.com/shamalawy/ssh-key-manager/backend/internal/authz"
	"github.com/shamalawy/ssh-key-manager/backend/internal/connectors"
	"github.com/shamalawy/ssh-key-manager/backend/internal/events"
	"github.com/shamalawy/ssh-key-manager/backend/internal/jobs"
	"github.com/shamalawy/ssh-key-manager/backend/internal/netguard"
	"github.com/shamalawy/ssh-key-manager/backend/internal/service"
	"github.com/shamalawy/ssh-key-manager/backend/internal/store"
	"github.com/shamalawy/ssh-key-manager/backend/internal/vault"
)

// Server holds everything the HTTP handlers need.
type Server struct {
	Auth        *service.AuthService
	Keys        *service.KeyService
	Deploy      *service.DeployService
	Rotation    *service.RotationService
	Reconcile   *service.ReconcileService
	Backup      *service.BackupService
	Consumers   *service.ConsumerService
	UserAdmin   *service.UserService
	Worker      *service.Worker
	Targets     *store.Targets
	Assignments *store.Assignments
	Credentials *store.Credentials
	Snapshots   *store.Snapshots
	Users       *store.Users
	Rotations   *store.Rotations
	Jobs        *store.Jobs
	Webhooks    *store.Webhooks
	Backups     *store.Backups
	Discovery   *store.Discovery
	Tokens      *store.Tokens
	Audit       *audit.Logger
	Vault       *vault.Vault
	Registry    *connectors.Registry
	Events      *events.Publisher
	Dispatcher  *events.Dispatcher
	Scheduler   *jobs.Scheduler
	Log         *slog.Logger

	// DB is pinged by /readyz to confirm database reachability.
	DB interface{ Ping(context.Context) error }
	// PublicURL is the external origin serving SKM (used to detect HTTPS
	// termination behind reverse proxies).
	PublicURL string
	// TrustedProxies lists reverse-proxy IP addresses or CIDRs whose
	// X-Forwarded-For and X-Forwarded-Proto headers are honoured.
	TrustedProxies []netip.Prefix
	// OutboundPolicy governs which addresses webhooks and HTTP consumers may dial.
	OutboundPolicy netguard.Policy

	// Issuer names this install in TOTP enrolment URIs.
	Issuer string
	// StaticFS serves the built single-page application when set.
	StaticFS http.Handler
}

type contextKey string

const (
	subjectKey contextKey = "skm.subject"
	tokenKey   contextKey = "skm.token"
)

// subjectFrom returns the authenticated subject for a request.
func subjectFrom(ctx context.Context) *authz.Subject {
	s, _ := ctx.Value(subjectKey).(*authz.Subject)
	return s
}

func tokenFrom(ctx context.Context) string {
	t, _ := ctx.Value(tokenKey).(string)
	return t
}

// Handler builds the full HTTP handler, routes and middleware included.
//
// Every route comes from routes(), which carries its own documentation. That
// is the only way the OpenAPI document and the reference page stay true: they
// are rendered from the same slice the mux is built from, so an endpoint
// cannot exist without being described, and a description cannot survive the
// endpoint it describes.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()

	for _, route := range s.routes() {
		pattern := route.Method + " " + route.Path
		if route.Public {
			mux.HandleFunc(pattern, route.Handler)
			continue
		}
		mux.Handle(pattern, s.requireAuth(route.Handler))
	}

	// The single-page application, when embedded.
	if s.StaticFS != nil {
		mux.Handle("/", s.spaHandler())
	}

	return s.recoverPanic(s.logRequests(s.securityHeaders(mux)))
}

// requireAuth resolves the bearer token into a subject.
func (s *Server) requireAuth(next http.HandlerFunc) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		token := bearerToken(r)
		if token == "" {
			writeError(w, service.ErrSessionInvalid)
			return
		}

		subject, err := s.Auth.Authenticate(r.Context(), token)
		if err != nil {
			writeError(w, err)
			return
		}
		if subject.TokenID == nil && subject.MustChangePassword && !allowedBeforePasswordChange(r.Method, r.URL.Path) {
			writeError(w, service.ErrPasswordChangeRequired)
			return
		}

		ctx := context.WithValue(r.Context(), subjectKey, subject)
		ctx = context.WithValue(ctx, tokenKey, token)
		next(w, r.WithContext(ctx))
	})
}

// allowedBeforePasswordChange lists what a session may do while its account is
// flagged must_change_password: find out who it is, change the password, or
// leave. API tokens are not gated — they are minted deliberately by an account
// that already signed in, and blocking automation on a flag it cannot clear
// would only break things silently.
func allowedBeforePasswordChange(method, path string) bool {
	switch method + " " + path {
	case "GET /api/v1/auth/me", "POST /api/v1/auth/logout", "POST /api/v1/auth/password":
		return true
	}
	return false
}

// bearerToken extracts the token from the Authorization header, falling back to
// a cookie so the SPA can use an HttpOnly session.
func bearerToken(r *http.Request) string {
	if h := r.Header.Get("Authorization"); h != "" {
		if after, found := strings.CutPrefix(h, "Bearer "); found {
			return strings.TrimSpace(after)
		}
	}
	if c, err := r.Cookie("skm_session"); err == nil {
		return c.Value
	}
	return ""
}

// securityHeaders applies defensive response headers.
//
// The CSP is restrictive by design: the SPA is self-contained, so there is no
// legitimate reason for it to load scripts or connect anywhere else.
func (s *Server) securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.Set("Content-Security-Policy",
			"default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "+
				"img-src 'self' data:; font-src 'self' data:; connect-src 'self'; "+
				"frame-ancestors 'none'; base-uri 'self'; form-action 'self'")

		// Anything returning key material must never be cached.
		if strings.Contains(r.URL.Path, "/reveal") || strings.Contains(r.URL.Path, "/auth/") {
			h.Set("Cache-Control", "no-store, no-cache, must-revalidate")
			h.Set("Pragma", "no-cache")
		}
		next.ServeHTTP(w, r)
	})
}

// statusRecorder captures the response status for logging.
//
// It must forward the optional ResponseWriter interfaces, not just embed the
// writer: without Flush, the Server-Sent Events handler's type assertion fails
// and the live stream never works at all — a failure invisible in tests that
// call the handler directly rather than through the middleware chain.
type statusRecorder struct {
	http.ResponseWriter
	status int
	bytes  int
}

// Flush forwards to the underlying writer so streaming responses reach the
// client instead of sitting in a buffer.
func (r *statusRecorder) Flush() {
	if f, ok := r.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

// Unwrap lets http.ResponseController reach the real writer, which is how a
// streaming handler clears its write deadline.
func (r *statusRecorder) Unwrap() http.ResponseWriter { return r.ResponseWriter }

func (r *statusRecorder) WriteHeader(status int) {
	r.status = status
	r.ResponseWriter.WriteHeader(status)
}

func (r *statusRecorder) Write(b []byte) (int, error) {
	if r.status == 0 {
		r.status = http.StatusOK
	}
	n, err := r.ResponseWriter.Write(b)
	r.bytes += n
	return n, err
}

func (s *Server) logRequests(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		rec := &statusRecorder{ResponseWriter: w}

		next.ServeHTTP(rec, r)

		if rec.status == 0 {
			rec.status = http.StatusOK
		}
		// Health checks would otherwise dominate the log.
		if r.URL.Path == "/healthz" || r.URL.Path == "/readyz" {
			return
		}

		// A client that navigated away is not a server problem, and logging it
		// at the same level as a real failure trains people to ignore the log.
		if r.Context().Err() != nil {
			s.Log.Debug("request abandoned by the client",
				"method", r.Method, "path", r.URL.Path,
				"duration", time.Since(start).Round(time.Millisecond))
			return
		}

		s.Log.Info("request",
			"method", r.Method,
			"path", r.URL.Path,
			"status", rec.status,
			"bytes", rec.bytes,
			"duration", time.Since(start).Round(time.Millisecond),
			"remote", s.clientIP(r))
	})
}

// recoverPanic keeps one bad request from taking down the process.
func (s *Server) recoverPanic(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if rec := recover(); rec != nil {
				s.Log.Error("panic in handler", "path", r.URL.Path, "panic", rec)
				writeJSON(w, http.StatusInternalServerError,
					ErrorBody{Error: "an internal error occurred", Code: "panic"})
			}
		}()
		next.ServeHTTP(w, r)
	})
}

// spaHandler serves the embedded application, falling back to index.html so
// client-side routes survive a page reload.
func (s *Server) spaHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// An unmatched /api path is a missing endpoint, not a client route.
		if strings.HasPrefix(r.URL.Path, "/api/") {
			writeJSON(w, http.StatusNotFound, ErrorBody{Error: "no such endpoint", Code: "not_found"})
			return
		}
		s.StaticFS.ServeHTTP(w, r)
	})
}

func remoteIP(remoteAddr string) string {
	host := remoteAddr
	if h, _, err := net.SplitHostPort(remoteAddr); err == nil {
		host = h
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		return addr.Unmap().String()
	}
	return host
}

func (s *Server) isTrustedAddr(addr netip.Addr) bool {
	if !addr.IsValid() {
		return false
	}
	addr = addr.Unmap()
	for _, pfx := range s.TrustedProxies {
		if pfx.Addr().Is4In6() && pfx.Bits() >= 96 {
			pfx = netip.PrefixFrom(pfx.Addr().Unmap(), pfx.Bits()-96)
		}
		if pfx.Contains(addr) {
			return true
		}
	}
	return false
}

func (s *Server) isTrustedProxy(host string) bool {
	addr, err := netip.ParseAddr(strings.TrimSpace(host))
	if err != nil {
		return false
	}
	return s.isTrustedAddr(addr)
}

// isSecureRequest reports whether the client reached SKM over HTTPS, either
// directly (TLS on this server), via an https:// PublicURL, or via
// X-Forwarded-Proto: https from a configured trusted proxy.
func (s *Server) isSecureRequest(r *http.Request) bool {
	if r.TLS != nil {
		return true
	}
	if strings.HasPrefix(strings.ToLower(strings.TrimSpace(s.PublicURL)), "https://") {
		return true
	}
	if s.isTrustedProxy(remoteIP(r.RemoteAddr)) {
		proto, _, _ := strings.Cut(r.Header.Get("X-Forwarded-Proto"), ",")
		if strings.EqualFold(strings.TrimSpace(proto), "https") {
			return true
		}
	}
	return false
}

// clientIP extracts the caller's address for the audit trail.
//
// X-Forwarded-For is honoured only when the immediate TCP peer belongs to
// TrustedProxies, walking right-to-left and stopping at the first untrusted
// hop so clients cannot spoof addresses by prepending headers.
// net.SplitHostPort handles IPv6 addresses like "[::1]:54321" safely for inet.
func (s *Server) clientIP(r *http.Request) string {
	peer := remoteIP(r.RemoteAddr)
	if !s.isTrustedProxy(peer) {
		return peer
	}

	fwd := r.Header.Get("X-Forwarded-For")
	if fwd == "" {
		return peer
	}

	parts := strings.Split(fwd, ",")
	lastValid := ""
	for i := len(parts) - 1; i >= 0; i-- {
		raw := strings.TrimSpace(parts[i])
		if raw == "" {
			continue
		}
		addr, err := netip.ParseAddr(raw)
		if err != nil {
			break
		}
		addr = addr.Unmap()
		lastValid = addr.String()
		if !s.isTrustedAddr(addr) {
			return lastValid
		}
	}
	if lastValid != "" {
		return lastValid
	}
	return peer
}

// handleHealth reports that the process is alive.
func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"status": "ok"})
}

// handleReady reports whether the server can actually serve traffic.
//
// Both PostgreSQL reachability and the vault seal are checked: an instance
// without database connectivity or with a sealed vault is reported as 503 so
// a load balancer stops routing traffic to it.
func (s *Server) handleReady(w http.ResponseWriter, r *http.Request) {
	dbOK := true
	if s.DB != nil {
		pingCtx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
		defer cancel()
		if err := s.DB.Ping(pingCtx); err != nil {
			dbOK = false
		}
	}

	sealed := s.Vault != nil && s.Vault.IsSealed()
	status := http.StatusOK
	state := "ready"
	if !dbOK {
		status = http.StatusServiceUnavailable
		state = "database_unavailable"
	} else if sealed {
		status = http.StatusServiceUnavailable
		state = "sealed"
	}

	writeJSON(w, status, map[string]any{
		"status":       state,
		"vault_sealed": sealed,
		"database_ok":  dbOK,
	})
}
