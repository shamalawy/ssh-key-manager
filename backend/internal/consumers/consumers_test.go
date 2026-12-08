package consumers

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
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
				"address": srv.URL,
				"path":    "ssh/keys/ci",
				"token":   "vault-token",
			},
		},
		{
			kind: "kubernetes_secret",
			config: map[string]any{
				"api_server":  srv.URL,
				"namespace":   "default",
				"secret_name": "deploy-key",
				"token":       "k8s-token",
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
