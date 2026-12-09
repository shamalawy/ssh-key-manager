package main

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type recordedCall struct {
	Method string
	Path   string
	Query  string
	Auth   string
	Body   map[string]any
}

func runCLI(t *testing.T, handler http.HandlerFunc, args ...string) (string, error) {
	t.Helper()
	srv := httptest.NewServer(handler)
	defer srv.Close()

	t.Setenv("SKM_TOKEN", "skmt_test_token")
	cmd := newRootCmd()
	var stdout, stderr bytes.Buffer
	cmd.SetOut(&stdout)
	cmd.SetErr(&stderr)
	cmd.SetArgs(append([]string{"--server", srv.URL}, args...))
	err := cmd.Execute()
	return stdout.String(), err
}

func recorder(t *testing.T, respStatus int, respBody any, calls *[]recordedCall) http.HandlerFunc {
	t.Helper()
	return func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		var decoded map[string]any
		if len(bytes.TrimSpace(raw)) > 0 {
			_ = json.Unmarshal(raw, &decoded)
		}
		*calls = append(*calls, recordedCall{
			Method: r.Method,
			Path:   r.URL.Path,
			Query:  r.URL.RawQuery,
			Auth:   r.Header.Get("Authorization"),
			Body:   decoded,
		})
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(respStatus)
		if respStatus != http.StatusNoContent && respBody != nil {
			_ = json.NewEncoder(w).Encode(respBody)
		}
	}
}

func TestKeysParityCommands(t *testing.T) {
	var calls []recordedCall

	out, err := runCLI(t, recorder(t, http.StatusOK, map[string]any{"id": "k1", "name": "renamed"}, &calls),
		"keys", "edit", "k1", "--name", "renamed", "--description", "rotated", "--tag", "prod,ops", "--clear-expiry", "--json")
	if err != nil {
		t.Fatalf("keys edit: %v", err)
	}
	if !strings.Contains(out, `"renamed"`) {
		t.Fatalf("expected JSON output, got %q", out)
	}
	c := calls[len(calls)-1]
	if c.Method != http.MethodPatch || c.Path != "/api/v1/keys/k1" || c.Auth != "Bearer skmt_test_token" {
		t.Fatalf("unexpected call: %+v", c)
	}
	if _, ok := c.Body["expires_at"]; !ok || c.Body["expires_at"] != nil {
		t.Fatalf("expected explicit null expires_at, got %+v", c.Body)
	}

	if _, err := runCLI(t, recorder(t, http.StatusOK, map[string]any{"name": "k1", "status": "compromised"}, &calls),
		"keys", "revoke", "k1", "--compromised", "--reason", "leaked"); err != nil {
		t.Fatalf("keys revoke: %v", err)
	}
	c = calls[len(calls)-1]
	if c.Method != http.MethodPost || c.Path != "/api/v1/keys/k1/revoke" || c.Body["compromised"] != true || c.Body["reason"] != "leaked" {
		t.Fatalf("unexpected revoke call: %+v", c)
	}

	if _, err := runCLI(t, recorder(t, http.StatusNoContent, nil, &calls), "keys", "delete", "k1"); err != nil {
		t.Fatalf("keys delete: %v", err)
	}
	c = calls[len(calls)-1]
	if c.Method != http.MethodDelete || c.Path != "/api/v1/keys/k1" {
		t.Fatalf("unexpected delete call: %+v", c)
	}
}

func TestTargetsAndLoginsCommands(t *testing.T) {
	var calls []recordedCall

	if _, err := runCLI(t, recorder(t, http.StatusCreated, map[string]any{"id": "t1", "name": "web-01"}, &calls),
		"targets", "add", "web-01", "--address", "10.0.0.5", "--kind", "linux", "--port", "2222", "--canary", "--tag", "prod"); err != nil {
		t.Fatalf("targets add: %v", err)
	}
	c := calls[len(calls)-1]
	if c.Method != http.MethodPost || c.Path != "/api/v1/targets" || c.Body["address"] != "10.0.0.5" || c.Body["is_canary"] != true {
		t.Fatalf("unexpected targets add call: %+v", c)
	}

	if _, err := runCLI(t, recorder(t, http.StatusOK, map[string]any{"id": "t1", "name": "web-02"}, &calls),
		"targets", "edit", "t1", "--name", "web-02", "--disable", "--clear-credential", "--reconcile-mode", "auto_heal"); err != nil {
		t.Fatalf("targets edit: %v", err)
	}
	c = calls[len(calls)-1]
	if c.Method != http.MethodPatch || c.Path != "/api/v1/targets/t1" || c.Body["enabled"] != false || c.Body["clear_credential"] != true {
		t.Fatalf("unexpected targets edit call: %+v", c)
	}

	// Contradictory flags fail cleanly without hitting network.
	if _, err := runCLI(t, recorder(t, http.StatusOK, nil, &calls), "targets", "edit", "t1", "--enable", "--disable"); err == nil {
		t.Fatalf("expected error for --enable + --disable")
	}

	if _, err := runCLI(t, recorder(t, http.StatusOK, map[string]any{"status": "deleted"}, &calls),
		"targets", "delete", "t1"); err != nil {
		t.Fatalf("targets delete: %v", err)
	}

	// targets logins subcommands
	if _, err := runCLI(t, recorder(t, http.StatusOK, map[string]any{"items": []any{map[string]any{"id": "p1", "username": "deploy"}}}, &calls),
		"targets", "logins", "list", "t1"); err != nil {
		t.Fatalf("targets logins list: %v", err)
	}
	if _, err := runCLI(t, recorder(t, http.StatusCreated, map[string]any{"id": "p2", "username": "ops"}, &calls),
		"targets", "logins", "add", "t1", "ops", "--sudo", "--path", "/home/ops/.ssh/authorized_keys"); err != nil {
		t.Fatalf("targets logins add: %v", err)
	}
	c = calls[len(calls)-1]
	if c.Method != http.MethodPost || c.Path != "/api/v1/targets/t1/principals" || c.Body["use_sudo"] != true {
		t.Fatalf("unexpected targets logins add: %+v", c)
	}
	if _, err := runCLI(t, recorder(t, http.StatusOK, map[string]any{"id": "p2", "username": "ops2"}, &calls),
		"targets", "logins", "edit", "t1", "p2", "--username", "ops2", "--no-sudo", "--disable"); err != nil {
		t.Fatalf("targets logins edit: %v", err)
	}
	c = calls[len(calls)-1]
	if c.Method != http.MethodPatch || c.Path != "/api/v1/targets/t1/principals/p2" || c.Body["use_sudo"] != false || c.Body["enabled"] != false {
		t.Fatalf("unexpected targets logins edit: %+v", c)
	}
	if _, err := runCLI(t, recorder(t, http.StatusOK, map[string]any{"status": "removed"}, &calls),
		"targets", "logins", "delete", "t1", "p2"); err != nil {
		t.Fatalf("targets logins delete: %v", err)
	}
}

func TestCredentialsClientsWebhooksCommands(t *testing.T) {
	var calls []recordedCall

	// Credentials (including connections alias and secret-file)
	secFile := filepath.Join(t.TempDir(), "secret.txt")
	if err := os.WriteFile(secFile, []byte("super-secret-pass\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := runCLI(t, recorder(t, http.StatusCreated, map[string]any{"id": "c1", "name": "prod-conn"}, &calls),
		"connections", "add", "prod-conn", "--kind", "ssh_password", "--username", "ubuntu", "--secret-file", secFile); err != nil {
		t.Fatalf("credentials add: %v", err)
	}
	c := calls[len(calls)-1]
	if c.Method != http.MethodPost || c.Path != "/api/v1/credentials" || c.Body["secret"] != "super-secret-pass" {
		t.Fatalf("unexpected credentials add: %+v", c)
	}

	if _, err := runCLI(t, recorder(t, http.StatusOK, map[string]any{"items": []any{}}, &calls), "credentials", "list"); err != nil {
		t.Fatalf("credentials list: %v", err)
	}
	if _, err := runCLI(t, recorder(t, http.StatusOK, map[string]any{"id": "c1", "name": "renamed"}, &calls),
		"credentials", "edit", "c1", "--name", "renamed"); err != nil {
		t.Fatalf("credentials edit: %v", err)
	}
	if _, err := runCLI(t, recorder(t, http.StatusNoContent, nil, &calls), "credentials", "delete", "c1"); err != nil {
		t.Fatalf("credentials delete: %v", err)
	}

	// Clients (including consumers alias)
	if _, err := runCLI(t, recorder(t, http.StatusOK, map[string]any{"items": []any{}}, &calls),
		"clients", "list", "--key", "k1"); err != nil {
		t.Fatalf("clients list: %v", err)
	}
	c = calls[len(calls)-1]
	if c.Path != "/api/v1/consumers" || c.Query != "key_id=k1" {
		t.Fatalf("unexpected clients list: %+v", c)
	}
	if _, err := runCLI(t, recorder(t, http.StatusCreated, map[string]any{"id": "s1", "name": "vault-cli"}, &calls),
		"consumers", "add", "vault-cli", "--kind", "file_drop", "--key", "k1", "--config", `{"path":"/tmp/id"}`); err != nil {
		t.Fatalf("clients add: %v", err)
	}
	c = calls[len(calls)-1]
	if c.Method != http.MethodPost || c.Path != "/api/v1/consumers" || c.Body["enabled"] != true {
		t.Fatalf("unexpected clients add: %+v", c)
	}
	if _, err := runCLI(t, recorder(t, http.StatusOK, map[string]any{"id": "s1", "name": "vault-cli2"}, &calls),
		"clients", "edit", "s1", "--name", "vault-cli2", "--disable"); err != nil {
		t.Fatalf("clients edit: %v", err)
	}
	if _, err := runCLI(t, recorder(t, http.StatusOK, map[string]any{"delivered": "s1"}, &calls),
		"clients", "deliver", "s1"); err != nil {
		t.Fatalf("clients deliver: %v", err)
	}
	if _, err := runCLI(t, recorder(t, http.StatusOK, map[string]any{"delivered": "s1", "key_id": "k2"}, &calls),
		"clients", "rebind", "s1", "k2"); err != nil {
		t.Fatalf("clients rebind: %v", err)
	}
	if _, err := runCLI(t, recorder(t, http.StatusNoContent, nil, &calls), "clients", "delete", "s1"); err != nil {
		t.Fatalf("clients delete: %v", err)
	}

	// Webhooks
	t.Setenv("SKM_WEBHOOK_SECRET", "whsec_test")
	if _, err := runCLI(t, recorder(t, http.StatusCreated, map[string]any{"webhook": map[string]any{"id": "w1", "name": "pager"}}, &calls),
		"webhooks", "add", "pager", "--url", "https://hooks.example.com/skm", "--event", "key.revoked", "--header", "X-Env: prod"); err != nil {
		t.Fatalf("webhooks add: %v", err)
	}
	c = calls[len(calls)-1]
	if c.Method != http.MethodPost || c.Path != "/api/v1/webhooks" || c.Body["secret"] != "whsec_test" {
		t.Fatalf("unexpected webhooks add: %+v", c)
	}
	if _, err := runCLI(t, recorder(t, http.StatusOK, map[string]any{"items": []any{}}, &calls), "webhooks", "list"); err != nil {
		t.Fatalf("webhooks list: %v", err)
	}
	if _, err := runCLI(t, recorder(t, http.StatusOK, map[string]any{"name": "pager", "enabled": false}, &calls), "webhooks", "disable", "w1"); err != nil {
		t.Fatalf("webhooks disable: %v", err)
	}
	if _, err := runCLI(t, recorder(t, http.StatusOK, map[string]any{"name": "pager", "enabled": true}, &calls), "webhooks", "enable", "w1"); err != nil {
		t.Fatalf("webhooks enable: %v", err)
	}
	if _, err := runCLI(t, recorder(t, http.StatusOK, map[string]any{"id": "d1", "state": "delivered"}, &calls), "webhooks", "test", "w1"); err != nil {
		t.Fatalf("webhooks test: %v", err)
	}
	if _, err := runCLI(t, recorder(t, http.StatusOK, map[string]any{"items": []any{}}, &calls), "webhooks", "deliveries", "--webhook", "w1", "--limit", "10"); err != nil {
		t.Fatalf("webhooks deliveries: %v", err)
	}
	c = calls[len(calls)-1]
	if c.Path != "/api/v1/webhooks/deliveries" || !strings.Contains(c.Query, "webhook_id=w1") || !strings.Contains(c.Query, "limit=10") {
		t.Fatalf("unexpected webhooks deliveries call: %+v", c)
	}
	if _, err := runCLI(t, recorder(t, http.StatusAccepted, map[string]any{"queued": "d1"}, &calls), "webhooks", "replay", "d1"); err != nil {
		t.Fatalf("webhooks replay: %v", err)
	}
	if _, err := runCLI(t, recorder(t, http.StatusNoContent, nil, &calls), "webhooks", "delete", "w1"); err != nil {
		t.Fatalf("webhooks delete: %v", err)
	}
}
