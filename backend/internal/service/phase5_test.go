package service

import (
	"context"
	"errors"
	"io"
	"log/slog"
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

func TestBackupOpenForDownloadAndAudit(t *testing.T) {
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

	svc := NewBackupService(BackupDeps{
		Backups:     store.NewBackups(pool),
		Keys:        keyStore,
		Targets:     store.NewTargets(pool),
		Assignments: store.NewAssignments(pool),
		Consumers:   store.NewConsumers(pool),
		Rotations:   store.NewRotations(pool),
		KeyService:  keySvc,
		Vault:       v,
		Audit:       auditLog,
		Publisher:   events.NewPublisher(events.NewBus(log), log),
		Logger:      log,
		Directory:   backupDir,
	})

	users := store.NewUsers(pool)
	u, err := users.Create(ctx, &store.User{
		Username: "bkp-admin", DisplayName: "bkp-admin", PasswordHash: "x", Active: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	subj := authz.NewSubject(u.ID, store.DefaultTenantID, "bkp-admin", authz.All, nil, nil)
	subj.MFAVerifiedAt = time.Now()

	b, err := svc.Create(ctx, subj, CreateRequest{
		Name:       "dl-test",
		Kind:       store.BackupFull,
		Passphrase: "very-strong-passphrase",
	})
	if err != nil {
		t.Fatalf("Create backup: %v", err)
	}

	// Stale MFA must be rejected for OpenForDownload.
	stale := authz.NewSubject(u.ID, store.DefaultTenantID, "bkp-admin", authz.All, nil, nil)
	if _, f, err := svc.OpenForDownload(ctx, stale, b.ID); !errors.Is(err, authz.ErrMFARequired) {
		if f != nil {
			_ = f.Close()
		}
		t.Fatalf("OpenForDownload without fresh MFA = %v, want ErrMFARequired", err)
	}

	// Path traversal / outside backup dir must be refused.
	outside, err := svc.backups.Create(ctx, &store.Backup{
		TenantID:  store.DefaultTenantID,
		Name:      "outside",
		Kind:      store.BackupMetadata,
		Location:  filepath.Join(backupDir, "..", "etc", "passwd"),
		State:     store.BackupCompleted,
		CreatedBy: &u.ID,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, f, err := svc.OpenForDownload(ctx, subj, outside.ID); err == nil {
		_ = f.Close()
		t.Fatal("expected error for archive outside backup directory")
	}

	// Valid download succeeds and records backup.download audit entry.
	rec, f, err := svc.OpenForDownload(ctx, subj, b.ID)
	if err != nil {
		t.Fatalf("OpenForDownload valid: %v", err)
	}
	_ = f.Close()
	if rec.ID != b.ID {
		t.Errorf("downloaded record ID = %s, want %s", rec.ID, b.ID)
	}

	evts, err := auditLog.Query(ctx, audit.Filter{Actions: []string{audit.ActionBackupDownload}})
	if err != nil || len(evts) != 1 {
		t.Fatalf("expected 1 backup.download audit event, got %d (err=%v)", len(evts), err)
	}
}

func TestConsumerServiceUpdatePreservesSecretToken(t *testing.T) {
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
	consumerSvc := NewConsumerService(store.NewConsumers(pool), keyStore, keySvc,
		consumers.NewRegistryWithPolicy(netguard.Policy{}), auditLog, log)

	users := store.NewUsers(pool)
	u, err := users.Create(ctx, &store.User{
		Username: "cons-admin", DisplayName: "cons-admin", PasswordHash: "x", Active: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	subj := authz.NewSubject(u.ID, store.DefaultTenantID, "cons-admin", authz.All, nil, nil)
	k, err := keySvc.Generate(ctx, subj, GenerateRequest{Name: "cons-k"})
	if err != nil {
		t.Fatal(err)
	}

	created, err := consumerSvc.Create(ctx, subj, &store.Consumer{
		Name: "vault-sink", Kind: store.ConsumerVaultKV, KeyID: k.ID, Enabled: true,
		Config: map[string]any{"address": "https://vault.example.com", "mount": "secret", "path": "ssh/ci", "token": "secret-tok"},
	})
	if err != nil {
		t.Fatal(err)
	}

	// Updating without PermKeyReveal is denied.
	writer := authz.NewSubject(uuid.New(), store.DefaultTenantID, "writer", []authz.Permission{authz.PermKeyWrite}, nil, nil)
	newName := "renamed-sink"
	if _, err := consumerSvc.Update(ctx, writer, created.ID, &newName, nil, nil); !errors.Is(err, authz.ErrDenied) {
		t.Fatalf("Update without key.reveal = %v, want ErrDenied", err)
	}

	// Updating config with blank token preserves existing encrypted secret token
	// and never exposes it in Consumer.Config.
	if !created.HasSecret {
		t.Fatalf("expected created.HasSecret=true")
	}
	if _, leaked := created.Config["token"]; leaked {
		t.Fatalf("expected token to be stripped from created.Config, got %v", created.Config["token"])
	}

	disabled := false
	updated, err := consumerSvc.Update(ctx, subj, created.ID, &newName, map[string]any{
		"address": "https://vault.example.com", "mount": "kv", "path": "ssh/ci2", "token": "",
	}, &disabled)
	if err != nil {
		t.Fatalf("Update consumer: %v", err)
	}
	if updated.Name != "renamed-sink" || updated.Enabled || !updated.HasSecret || updated.Config["mount"] != "kv" {
		t.Fatalf("unexpected updated consumer: %+v", updated)
	}
	if _, leaked := updated.Config["token"]; leaked {
		t.Fatalf("expected token to be stripped from updated.Config")
	}

	// Verify DB row stores sealed ciphertext == "secret-tok" and JSONB config omits it.
	sealed, err := consumerSvc.consumers.LoadSecret(ctx, store.DefaultTenantID, created.ID)
	if err != nil {
		t.Fatalf("LoadSecret: %v", err)
	}
	plain, err := v.Decrypt(sealed, []byte(created.ID.String()))
	if err != nil || string(plain) != "secret-tok" {
		t.Fatalf("decrypted token = %q, err=%v; want secret-tok", string(plain), err)
	}
	var rawCfg string
	if err := pool.QueryRow(ctx, `SELECT config::text FROM consumers WHERE id = $1`, created.ID).Scan(&rawCfg); err != nil {
		t.Fatal(err)
	}
	if rawCfg == "" || string(rawCfg) == `null` {
		t.Fatalf("unexpected raw config %q", rawCfg)
	}
	if len(rawCfg) > 0 && (containsStr(rawCfg, "secret-tok") || containsStr(rawCfg, `"token"`)) {
		t.Fatalf("plaintext token leaked into DB config JSONB: %s", rawCfg)
	}

	// Replacing token updates the vault ciphertext.
	updated2, err := consumerSvc.Update(ctx, subj, created.ID, nil, map[string]any{
		"address": "https://vault.example.com", "mount": "kv", "path": "ssh/ci2", "token": "new-tok",
	}, nil)
	if err != nil || !updated2.HasSecret {
		t.Fatalf("Update rotating token: %v", err)
	}
	sealed2, err := consumerSvc.consumers.LoadSecret(ctx, store.DefaultTenantID, created.ID)
	if err != nil {
		t.Fatal(err)
	}
	plain2, err := v.Decrypt(sealed2, []byte(created.ID.String()))
	if err != nil || string(plain2) != "new-tok" {
		t.Fatalf("decrypted rotated token = %q, err=%v; want new-tok", string(plain2), err)
	}
}

func containsStr(haystack, needle string) bool {
	return len(needle) == 0 || (len(haystack) >= len(needle) && func() bool {
		for i := 0; i <= len(haystack)-len(needle); i++ {
			if haystack[i:i+len(needle)] == needle {
				return true
			}
		}
		return false
	}())
}
