package service

import (
	"context"
	"errors"
	"testing"

	"github.com/google/uuid"

	"github.com/shamalawy/ssh-key-manager/backend/internal/authz"
)

func TestConsumerServiceRebindPermissions(t *testing.T) {
	svc := &ConsumerService{}
	tenantID := uuid.New()
	consumerID := uuid.New()
	keyID := uuid.New()

	writerOnly := authz.NewSubject(uuid.New(), tenantID, "writer", []authz.Permission{authz.PermKeyWrite}, nil, nil)
	if err := svc.Rebind(context.Background(), writerOnly, consumerID, keyID); !errors.Is(err, authz.ErrDenied) {
		t.Fatalf("Rebind with key.write only = %v, want authz.ErrDenied", err)
	}

	revealerOnly := authz.NewSubject(uuid.New(), tenantID, "revealer", []authz.Permission{authz.PermKeyReveal}, nil, nil)
	if err := svc.RebindForRotation(context.Background(), revealerOnly, consumerID, keyID); !errors.Is(err, authz.ErrDenied) {
		t.Fatalf("RebindForRotation without rotation.execute = %v, want authz.ErrDenied", err)
	}
}
