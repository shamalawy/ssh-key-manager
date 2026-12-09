package consumers

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/shamalawy/ssh-key-manager/backend/internal/netguard"
)

func TestHTTPSinksBlockLoopbackByDefault(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	strictReg := NewRegistry()
	allowReg := NewRegistryWithPolicy(netguard.Policy{
		AllowedCIDRs: []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")},
	})

	cases := []struct {
		kind   string
		config map[string]any
	}{
		{
			kind: "webhook",
			config: map[string]any{
				"url":            srv.URL,
				"allow_insecure": "true",
			},
		},
		{
			kind: "vault_kv",
			config: map[string]any{
				"address":        srv.URL,
				"path":           "ssh/keys/ci",
				"token":          "vault-token",
				"allow_insecure": true,
			},
		},
		{
			kind: "kubernetes_secret",
			config: map[string]any{
				"api_server":     srv.URL,
				"namespace":      "default",
				"secret_name":    "deploy-key",
				"token":          "k8s-token",
				"allow_insecure": true,
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.kind, func(t *testing.T) {
			beforeHits := hits.Load()
			d := Delivery{
				ConsumerName: "test-" + tc.kind,
				KeyName:      "ci-key",
				Fingerprint:  "SHA256:abc",
				PublicKey:    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA test",
				PrivatePEM:   []byte("PRIVATE-KEY-MATERIAL"),
				Config:       tc.config,
			}

			strictSink, err := strictReg.Get(tc.kind)
			if err != nil {
				t.Fatal(err)
			}
			if err := strictSink.Deliver(context.Background(), d); !errors.Is(err, netguard.ErrBlocked) {
				t.Fatalf("strict %s Deliver err = %v, want netguard.ErrBlocked", tc.kind, err)
			}
			if hits.Load() != beforeHits {
				t.Fatalf("strict %s hit loopback server", tc.kind)
			}

			allowSink, err := allowReg.Get(tc.kind)
			if err != nil {
				t.Fatal(err)
			}
			if err := allowSink.Deliver(context.Background(), d); err != nil {
				t.Fatalf("allowed %s Deliver err = %v", tc.kind, err)
			}
			if hits.Load() != beforeHits+1 {
				t.Fatalf("allowed %s hits = %d, want %d", tc.kind, hits.Load()-beforeHits, 1)
			}
		})
	}
}

func TestHTTPSinksRequireHTTPSByDefault(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	reg := NewRegistryWithPolicy(netguard.Policy{
		AllowedCIDRs: []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")},
	})

	cases := []struct {
		kind   string
		config map[string]any
	}{
		{
			kind:   "webhook",
			config: map[string]any{"url": srv.URL},
		},
		{
			kind:   "vault_kv",
			config: map[string]any{"address": srv.URL, "path": "ssh/keys/ci", "token": "vault-token"},
		},
		{
			kind:   "kubernetes_secret",
			config: map[string]any{"api_server": srv.URL, "namespace": "default", "secret_name": "deploy-key", "token": "k8s-token"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.kind, func(t *testing.T) {
			sink, err := reg.Get(tc.kind)
			if err != nil {
				t.Fatal(err)
			}
			d := Delivery{
				ConsumerName: "test-" + tc.kind,
				KeyName:      "ci-key",
				Fingerprint:  "SHA256:abc",
				PublicKey:    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA test",
				PrivatePEM:   []byte("PRIVATE-KEY-MATERIAL"),
				Config:       tc.config,
			}

			before := hits.Load()
			if err := sink.Deliver(context.Background(), d); !errors.Is(err, ErrConfig) {
				t.Fatalf("Deliver without https returned %v, want ErrConfig", err)
			}
			if hits.Load() != before {
				t.Fatalf("Deliver without https made outbound HTTP call")
			}

			// Verify both boolean true and string "true" opt-in work.
			for _, flag := range []any{true, "true"} {
				cfg := make(map[string]any, len(tc.config)+1)
				for k, v := range tc.config {
					cfg[k] = v
				}
				cfg["allow_insecure"] = flag
				dOverride := d
				dOverride.Config = cfg

				prev := hits.Load()
				if err := sink.Deliver(context.Background(), dOverride); err != nil {
					t.Fatalf("Deliver with allow_insecure=%v failed: %v", flag, err)
				}
				if hits.Load() != prev+1 {
					t.Fatalf("Deliver with allow_insecure=%v hits=%d, want %d", flag, hits.Load()-prev, 1)
				}
			}
		})
	}
}

func TestValidateDestination(t *testing.T) {
	strict := netguard.Policy{}
	allowLoopback := netguard.Policy{
		AllowedCIDRs: []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")},
	}

	tests := []struct {
		name    string
		kind    string
		cfg     map[string]any
		policy  netguard.Policy
		wantErr error
	}{
		{"valid https webhook", "webhook", map[string]any{"url": "https://hooks.example.com/skm"}, strict, nil},
		{"valid https vault_kv", "vault_kv", map[string]any{"address": "https://vault.example.com:8200"}, strict, nil},
		{"valid https k8s", "kubernetes_secret", map[string]any{"api_server": "https://k8s.example.com:6443"}, strict, nil},
		{"http webhook rejected", "webhook", map[string]any{"url": "http://hooks.example.com/skm"}, strict, ErrConfig},
		{"http vault_kv rejected", "vault_kv", map[string]any{"address": "http://vault.example.com:8200"}, strict, ErrConfig},
		{"http k8s rejected", "kubernetes_secret", map[string]any{"api_server": "http://k8s.example.com:6443"}, strict, ErrConfig},
		{"http vault_kv allowed with override", "vault_kv", map[string]any{"address": "http://127.0.0.1:8200", "allow_insecure": true}, allowLoopback, nil},
		{"loopback blocked on webhook", "webhook", map[string]any{"url": "https://127.0.0.1/hook"}, strict, netguard.ErrBlocked},
		{"metadata blocked on vault_kv", "vault_kv", map[string]any{"address": "https://169.254.169.254/v1"}, strict, netguard.ErrBlocked},
		{"private ip blocked on k8s", "kubernetes_secret", map[string]any{"api_server": "https://10.0.0.5:6443"}, strict, netguard.ErrBlocked},
		{"missing webhook url", "webhook", map[string]any{}, strict, ErrConfig},
		{"missing vault address", "vault_kv", map[string]any{"path": "secret/a"}, strict, ErrConfig},
		{"missing k8s api_server", "kubernetes_secret", map[string]any{"namespace": "default"}, strict, ErrConfig},
		{"non-http kinds pass", "file_drop", map[string]any{"path": "/tmp/key"}, strict, nil},
		{"ssh_file passes", "ssh_file", map[string]any{"path": "/home/u/.ssh/id_ed25519"}, strict, nil},
		{"env_export passes", "env_export", map[string]any{"path": "/tmp/env"}, strict, nil},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidateDestination(tc.kind, tc.cfg, tc.policy)
			if tc.wantErr == nil {
				if err != nil {
					t.Fatalf("ValidateDestination() unexpected error: %v", err)
				}
				return
			}
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("ValidateDestination() err = %v, want %v", err, tc.wantErr)
			}
		})
	}
}

func TestHTTPSinksDoNotLeakEchoedPrivateKeyInErrors(t *testing.T) {
	sentinel := "-----BEGIN OPENSSH PRIVATE KEY-----\nSECRET-ECHO-CHECK\n-----END OPENSSH PRIVATE KEY-----"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte("upstream echoed: " + sentinel))
	}))
	defer srv.Close()

	reg := NewRegistryWithPolicy(netguard.Policy{
		AllowedCIDRs: []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")},
	})

	cases := []struct {
		kind   string
		config map[string]any
	}{
		{
			kind:   "webhook",
			config: map[string]any{"url": srv.URL, "allow_insecure": true},
		},
		{
			kind:   "vault_kv",
			config: map[string]any{"address": srv.URL, "path": "ssh/keys/ci", "token": "vault-token", "allow_insecure": true},
		},
		{
			kind:   "kubernetes_secret",
			config: map[string]any{"api_server": srv.URL, "namespace": "default", "secret_name": "deploy-key", "token": "k8s-token", "allow_insecure": true},
		},
	}

	for _, tc := range cases {
		t.Run(tc.kind, func(t *testing.T) {
			sink, err := reg.Get(tc.kind)
			if err != nil {
				t.Fatal(err)
			}
			err = sink.Deliver(context.Background(), Delivery{
				ConsumerName: "echo-" + tc.kind,
				KeyName:      "ci-key",
				Fingerprint:  "SHA256:abc",
				PublicKey:    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA test",
				PrivatePEM:   []byte(sentinel),
				Config:       tc.config,
			})
			if err == nil {
				t.Fatalf("expected error on HTTP 500, got nil")
			}
			if strings.Contains(err.Error(), sentinel) || strings.Contains(err.Error(), "SECRET-ECHO-CHECK") {
				t.Fatalf("%s error leaked response body / secret: %v", tc.kind, err)
			}
		})
	}
}

func TestFileDropAcceptsBoolWritePublic(t *testing.T) {
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "id_ed25519")
	pubLine := "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA filedrop-test"

	sink := &FileDrop{}
	if err := sink.Deliver(context.Background(), Delivery{
		ConsumerName: "local-drop",
		KeyName:      "drop-key",
		PublicKey:    pubLine,
		PrivatePEM:   []byte("KEY-BYTES\n"),
		Config: map[string]any{
			"path":         keyPath,
			"write_public": true,
		},
	}); err != nil {
		t.Fatalf("FileDrop.Deliver() error: %v", err)
	}

	if _, err := os.Stat(keyPath); err != nil {
		t.Fatalf("private key file missing: %v", err)
	}
	gotPub, err := os.ReadFile(keyPath + ".pub")
	if err != nil {
		t.Fatalf("public key file missing: %v", err)
	}
	if strings.TrimSpace(string(gotPub)) != pubLine {
		t.Fatalf("public key = %q, want %q", strings.TrimSpace(string(gotPub)), pubLine)
	}
}
