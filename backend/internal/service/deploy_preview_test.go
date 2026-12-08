package service

import (
	"context"
	"errors"
	"testing"

	"github.com/google/uuid"

	"github.com/shamalawy/ssh-key-manager/backend/internal/authz"
	"github.com/shamalawy/ssh-key-manager/backend/internal/connectors"
	"github.com/shamalawy/ssh-key-manager/backend/internal/store"
)

func TestFilterDryRunDesired(t *testing.T) {
	k1 := uuid.New()
	k2 := uuid.New()
	k3 := uuid.New()
	kRevoked := uuid.New()

	desired := []connectors.DesiredKey{
		{PublicLine: "ssh-ed25519 AAA1", Fingerprint: "SHA256:1", Comment: "k1"},
		{PublicLine: "ssh-ed25519 AAA2", Fingerprint: "SHA256:2", Comment: "k2"},
	}
	assignments := []store.Assignment{
		{ID: uuid.New(), KeyID: k1},
		{ID: uuid.New(), KeyID: k2},
	}

	keys := map[uuid.UUID]*store.Key{
		k3: {
			ID:          k3,
			PublicKey:   "ssh-ed25519 AAA3",
			Fingerprint: "SHA256:3",
			Comment:     "k3",
			Status:      store.KeyStatusActive,
		},
		kRevoked: {
			ID:          kRevoked,
			PublicKey:   "ssh-ed25519 AAAR",
			Fingerprint: "SHA256:R",
			Comment:     "revoked",
			Status:      store.KeyStatusRevoked,
		},
	}

	gotDesired, gotAssignments, err := filterDryRunDesired(
		desired,
		assignments,
		[]uuid.UUID{k1, k3, k3, kRevoked},
		[]uuid.UUID{k2},
		func(id uuid.UUID) (*store.Key, error) {
			k, ok := keys[id]
			if !ok {
				return nil, errors.New("not found")
			}
			return k, nil
		},
	)
	if err != nil {
		t.Fatalf("filterDryRunDesired: %v", err)
	}
	if len(gotAssignments) != 1 || gotAssignments[0].KeyID != k1 {
		t.Fatalf("expected only k1 assignment after excluding k2, got %+v", gotAssignments)
	}
	if len(gotDesired) != 2 {
		t.Fatalf("expected 2 desired keys (k1 + k3), got %d: %+v", len(gotDesired), gotDesired)
	}
	if gotDesired[0].Fingerprint != "SHA256:1" || gotDesired[1].Fingerprint != "SHA256:3" {
		t.Fatalf("unexpected desired fingerprints: %+v", gotDesired)
	}
}

func TestDeployRejectsDryRunOverridesWhenApplying(t *testing.T) {
	svc := &DeployService{}
	subj := &authz.Subject{UserID: uuid.New()}
	_, err := svc.Deploy(context.Background(), subj, uuid.New(), uuid.New(), DeployOptions{
		DryRun:        false,
		IncludeKeyIDs: []uuid.UUID{uuid.New()},
	})
	if err == nil {
		t.Fatal("expected Deploy to reject IncludeKeyIDs when DryRun is false")
	}

	_, err = svc.Deploy(context.Background(), subj, uuid.New(), uuid.New(), DeployOptions{
		DryRun:        false,
		ExcludeKeyIDs: []uuid.UUID{uuid.New()},
	})
	if err == nil {
		t.Fatal("expected Deploy to reject ExcludeKeyIDs when DryRun is false")
	}
}
