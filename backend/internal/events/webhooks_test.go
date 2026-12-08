package events

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sync/atomic"
	"testing"

	"github.com/google/uuid"

	"github.com/shamalawy/ssh-key-manager/backend/internal/netguard"
	"github.com/shamalawy/ssh-key-manager/backend/internal/store"
)

func TestDispatcherSendSSRFProtection(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	hook := &store.Webhook{ID: uuid.New(), Name: "local", URL: srv.URL}
	delivery := &store.WebhookDelivery{
		ID:        uuid.New(),
		WebhookID: hook.ID,
		Event:     TypeKeyCreated,
		Payload:   []byte(`{"type":"key.created"}`),
	}

	strict := NewDispatcher(nil, nil, quietLogger())
	_, _, err := strict.send(context.Background(), hook, delivery)
	if !errors.Is(err, netguard.ErrBlocked) {
		t.Fatalf("strict dispatcher err = %v, want netguard.ErrBlocked", err)
	}
	if hits.Load() != 0 {
		t.Fatalf("strict dispatcher reached loopback server %d time(s)", hits.Load())
	}

	allowLoopback := netguard.Policy{
		AllowedCIDRs: []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")},
	}
	permitted := NewDispatcherWithPolicy(nil, nil, quietLogger(), allowLoopback)
	status, _, err := permitted.send(context.Background(), hook, delivery)
	if err != nil {
		t.Fatalf("permitted dispatcher err = %v", err)
	}
	if status != http.StatusOK || hits.Load() != 1 {
		t.Fatalf("status=%d hits=%d, want 200 and 1", status, hits.Load())
	}
}
