package service

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/shamalawy/ssh-key-manager/backend/internal/audit"
	"github.com/shamalawy/ssh-key-manager/backend/internal/authz"
	"github.com/shamalawy/ssh-key-manager/backend/internal/consumers"
	"github.com/shamalawy/ssh-key-manager/backend/internal/dbtest"
	"github.com/shamalawy/ssh-key-manager/backend/internal/events"
	"github.com/shamalawy/ssh-key-manager/backend/internal/netguard"
	"github.com/shamalawy/ssh-key-manager/backend/internal/store"
	"github.com/shamalawy/ssh-key-manager/backend/internal/vault"
)

func TestConsumerVaultEncryptsAndDeliversToken(t *testing.T) {
	pool := dbtest.New(t)
	ctx := context.Background()

	v := vault.New()
	if err := v.Unseal(1, make([]byte, vault.KeyLen)); err != nil {
		t.Fatal(err)
	}

	var gotAuth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("X-Vault-Token")
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	auditLog := audit.New(pool)
	keyStore := store.NewKeys(pool)
	keySvc := NewKeyService(keyStore, v, auditLog)
	policy := netguard.Policy{AllowedCIDRs: []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}}
	consumerSvc := NewConsumerService(store.NewConsumers(pool), keyStore, keySvc,
		consumers.NewRegistryWithPolicy(policy), auditLog, log).WithVault(v)

	u, err := store.NewUsers(pool).Create(ctx, &store.User{
		Username: "cons-deliv", DisplayName: "cons-deliv", PasswordHash: "x", Active: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	subj := authz.NewSubject(u.ID, store.DefaultTenantID, "cons-deliv", authz.All, nil, nil)
	k, err := keySvc.Generate(ctx, subj, GenerateRequest{Name: "cons-deliv-k"})
	if err != nil {
		t.Fatal(err)
	}

	created, err := consumerSvc.Create(ctx, subj, &store.Consumer{
		Name: "vault-deliv", Kind: store.ConsumerVaultKV, KeyID: k.ID, Enabled: true,
		Config: map[string]any{
			"address": srv.URL, "mount": "secret", "path": "ssh/app",
			"token": "vault-root-secret", "allow_insecure": true,
		},
	})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if !created.HasSecret {
		t.Fatalf("expected HasSecret=true on created consumer")
	}

	listed, err := consumerSvc.List(ctx, subj, &k.ID)
	if err != nil || len(listed) != 1 {
		t.Fatalf("List = %+v, %v", listed, err)
	}
	if _, leaked := listed[0].Config["token"]; leaked || !listed[0].HasSecret {
		t.Fatalf("List exposed token or dropped HasSecret: %+v", listed[0])
	}

	if err := consumerSvc.Redeliver(ctx, subj, created.ID); err != nil {
		t.Fatalf("Redeliver: %v", err)
	}
	if gotAuth != "vault-root-secret" {
		t.Fatalf("delivered X-Vault-Token = %q, want vault-root-secret", gotAuth)
	}
}

func TestBackupRestorePathConfinement(t *testing.T) {
	pool := dbtest.New(t)
	ctx := context.Background()

	v := vault.New()
	if err := v.Unseal(1, make([]byte, vault.KeyLen)); err != nil {
		t.Fatal(err)
	}

	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	auditLog := audit.New(pool)
	keyStore := store.NewKeys(pool)
	keySvc := NewKeyService(keyStore, v, auditLog)
	backupDir := t.TempDir()
	outsideDir := t.TempDir()

	svc := NewBackupService(BackupDeps{
		Backups: store.NewBackups(pool), Keys: keyStore,
		Targets: store.NewTargets(pool), Assignments: store.NewAssignments(pool),
		Consumers: store.NewConsumers(pool), Rotations: store.NewRotations(pool),
		KeyService: keySvc, Vault: v, Audit: auditLog,
		Publisher: events.NewPublisher(events.NewBus(log), log),
		Logger:    log, Directory: backupDir,
	})

	u, err := store.NewUsers(pool).Create(ctx, &store.User{
		Username: "bkp-confine", DisplayName: "bkp-confine", PasswordHash: "x", Active: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	subj := authz.NewSubject(u.ID, store.DefaultTenantID, "bkp-confine", authz.All, nil, nil)
	subj.MFAVerifiedAt = time.Now()

	if _, err := svc.GenerateTestKeyAndArchive(ctx, subj, "valid-arch"); err != nil {
		t.Fatalf("creating archive: %v", err)
	}

	outsideFile := filepath.Join(outsideDir, "outside.skmbak")
	if err := os.WriteFile(outsideFile, []byte("nope"), 0o600); err != nil {
		t.Fatal(err)
	}
	symlinkEscape := filepath.Join(backupDir, "escape.skmbak")
	if err := os.Symlink(outsideFile, symlinkEscape); err != nil {
		t.Fatal(err)
	}

	for _, bad := range []string{"", "../outside.skmbak", outsideFile, symlinkEscape} {
		if _, err := svc.Restore(ctx, subj, bad, "very-strong-passphrase"); !errors.Is(err, ErrInvalidBackupPath) {
			t.Errorf("Restore(%q) = %v, want ErrInvalidBackupPath", bad, err)
		}
	}

	// Relative filename inside backupDir is confined and readable.
	res, err := svc.Restore(ctx, subj, "valid-arch.skmbak", "very-strong-passphrase")
	if err != nil {
		t.Fatalf("Restore relative inside backupDir: %v", err)
	}
	if res.KeysSkipped != 1 {
		t.Errorf("KeysSkipped = %d, want 1", res.KeysSkipped)
	}
}

func (s *BackupService) GenerateTestKeyAndArchive(ctx context.Context, subj *authz.Subject, name string) (*store.Backup, error) {
	if _, err := s.keySvc.Generate(ctx, subj, GenerateRequest{Name: "k-" + name}); err != nil {
		return nil, err
	}
	return s.Create(ctx, subj, CreateRequest{
		Name: name, Kind: store.BackupFull, Passphrase: "very-strong-passphrase",
	})
}

func TestPaginationCountsAndOffsetsAcrossStores(t *testing.T) {
	pool := dbtest.New(t)
	ctx := context.Background()

	v := vault.New()
	if err := v.Unseal(1, make([]byte, vault.KeyLen)); err != nil {
		t.Fatal(err)
	}
	auditLog := audit.New(pool)
	keyStore := store.NewKeys(pool)
	keySvc := NewKeyService(keyStore, v, auditLog)
	targetStore := store.NewTargets(pool)
	jobStore := store.NewJobs(pool)
	rotStore := store.NewRotations(pool)
	discStore := store.NewDiscovery(pool)

	u, err := store.NewUsers(pool).Create(ctx, &store.User{
		Username: "page-admin", DisplayName: "page-admin", PasswordHash: "x", Active: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	subj := authz.NewSubject(u.ID, store.DefaultTenantID, "page-admin", authz.All, nil, nil)

	// 1. Keys pagination + count (3 keys, page size 2).
	var createdKeys []*store.Key
	for i := 0; i < 3; i++ {
		k, err := keySvc.Generate(ctx, subj, GenerateRequest{Name: fmt.Sprintf("pg-key-%d", i)})
		if err != nil {
			t.Fatal(err)
		}
		createdKeys = append(createdKeys, k)
	}
	kf := store.KeyFilter{TenantID: store.DefaultTenantID, Limit: 2, Offset: 2}
	kPage2, err := keySvc.List(ctx, subj, kf)
	if err != nil || len(kPage2) != 1 {
		t.Fatalf("Keys page 2 = %d items (err=%v), want 1", len(kPage2), err)
	}
	kTotal, err := keySvc.Count(ctx, subj, kf)
	if err != nil || kTotal != 3 {
		t.Fatalf("Keys Count = %d (err=%v), want 3", kTotal, err)
	}

	// 2. Targets pagination + ScopeTags isolation.
	for i := 0; i < 3; i++ {
		tags := []string{"prod"}
		if i == 2 {
			tags = []string{"staging"}
		}
		if _, err := targetStore.Create(ctx, &store.Target{
			Name: fmt.Sprintf("pg-srv-%d", i), Kind: "linux", Connector: "linux",
			Address: fmt.Sprintf("10.0.0.%d", i+1), Port: 22, Tags: tags, Enabled: true,
		}); err != nil {
			t.Fatal(err)
		}
	}
	tf := store.TargetFilter{TenantID: store.DefaultTenantID, ScopeTags: []string{"prod"}, Limit: 1, Offset: 1}
	tPage, err := targetStore.List(ctx, tf)
	if err != nil || len(tPage) != 1 {
		t.Fatalf("Scoped targets page = %d items (err=%v), want 1", len(tPage), err)
	}
	tTotal, err := targetStore.Count(ctx, tf)
	if err != nil || tTotal != 2 {
		t.Fatalf("Scoped targets Count = %d (err=%v), want 2", tTotal, err)
	}

	// 3. Jobs pagination + count.
	for i := 0; i < 3; i++ {
		if _, err := jobStore.Enqueue(ctx, &store.Job{Type: store.JobTypeDeploy}); err != nil {
			t.Fatal(err)
		}
	}
	jf := store.JobFilter{TenantID: store.DefaultTenantID, Types: []string{store.JobTypeDeploy}, Limit: 2, Offset: 2}
	jPage, err := jobStore.List(ctx, jf)
	if err != nil || len(jPage) != 1 {
		t.Fatalf("Jobs page 2 = %d items (err=%v), want 1", len(jPage), err)
	}
	jTotal, err := jobStore.Count(ctx, jf)
	if err != nil || jTotal != 3 {
		t.Fatalf("Jobs Count = %d (err=%v), want 3", jTotal, err)
	}

	// 4. Rotations pagination + count.
	for i := 0; i < 3; i++ {
		if _, err := rotStore.CreateRotation(ctx, &store.Rotation{
			OldKeyID: &createdKeys[0].ID, State: store.RotationPlanned, Trigger: store.TriggerManual,
		}); err != nil {
			t.Fatal(err)
		}
	}
	rPage, err := rotStore.ListRotationsPage(ctx, store.DefaultTenantID, nil, 2, 2)
	if err != nil || len(rPage) != 1 {
		t.Fatalf("Rotations page 2 = %d items (err=%v), want 1", len(rPage), err)
	}
	rTotal, err := rotStore.CountRotations(ctx, store.DefaultTenantID, nil)
	if err != nil || rTotal != 3 {
		t.Fatalf("Rotations Count = %d (err=%v), want 3", rTotal, err)
	}

	// 5. Audit offset + count.
	af := audit.Filter{TenantID: store.DefaultTenantID, Actions: []string{audit.ActionKeyCreate}, Limit: 2, Offset: 2}
	aPage, err := auditLog.Query(ctx, af)
	if err != nil || len(aPage) != 1 {
		t.Fatalf("Audit page 2 = %d items (err=%v), want 1", len(aPage), err)
	}
	aTotal, err := auditLog.Count(ctx, af)
	if err != nil || aTotal != 3 {
		t.Fatalf("Audit Count = %d (err=%v), want 3", aTotal, err)
	}

	// 6. Discovered keys offset + count.
	tgt := tPage[0]
	pr, err := targetStore.CreatePrincipal(ctx, &store.Principal{TargetID: tgt.ID, Username: "ubuntu", Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		if _, err := discStore.Observe(ctx, &store.DiscoveredKey{
			TargetID: tgt.ID, PrincipalID: pr.ID,
			Fingerprint: fmt.Sprintf("SHA256:fp-%d-%s", i, uuid.NewString()),
			PublicKey:   "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA", Algorithm: "ssh-ed25519",
		}); err != nil {
			t.Fatal(err)
		}
	}
	df := store.DiscoveryFilter{TenantID: store.DefaultTenantID, Limit: 2, Offset: 2}
	dPage, err := discStore.List(ctx, df)
	if err != nil || len(dPage) != 1 {
		t.Fatalf("Discovered page 2 = %d items (err=%v), want 1", len(dPage), err)
	}
	dTotal, err := discStore.Count(ctx, df)
	if err != nil || dTotal != 3 {
		t.Fatalf("Discovered Count = %d (err=%v), want 3", dTotal, err)
	}
}
