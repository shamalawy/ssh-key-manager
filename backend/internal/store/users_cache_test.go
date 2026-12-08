package store

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/shamalawy/ssh-key-manager/backend/internal/authz"
)

func TestLoadSubjectCachesAndClones(t *testing.T) {
	t0 := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	now := t0
	var nowMu sync.Mutex

	tenantID := uuid.New()
	userID := uuid.New()
	var loads atomic.Int32

	u := NewUsers(nil)
	u.cacheTTL = 15 * time.Second
	u.now = func() time.Time {
		nowMu.Lock()
		defer nowMu.Unlock()
		return now
	}
	u.loadSubjectDB = func(_ context.Context, tid, uid uuid.UUID) (*authz.Subject, error) {
		loads.Add(1)
		s := authz.NewSubject(uid, tid, "alice", []authz.Permission{authz.PermKeyRead, authz.PermKeyWrite}, nil, nil)
		s.Scopes = []string{"prod"}
		return s, nil
	}

	first, err := u.LoadSubject(context.Background(), tenantID, userID)
	if err != nil {
		t.Fatalf("first LoadSubject: %v", err)
	}
	if loads.Load() != 1 {
		t.Fatalf("loads = %d, want 1", loads.Load())
	}

	// Mutate the first returned subject to simulate per-request restriction.
	sessID := uuid.New()
	first.SessionID = &sessID
	first.Scopes[0] = "dev"
	first.Restrict([]authz.Permission{authz.PermKeyRead})

	second, err := u.LoadSubject(context.Background(), tenantID, userID)
	if err != nil {
		t.Fatalf("second LoadSubject: %v", err)
	}
	if loads.Load() != 1 {
		t.Fatalf("cache miss on second call: loads = %d, want 1", loads.Load())
	}
	if second.SessionID != nil {
		t.Fatalf("cached subject inherited SessionID %v", *second.SessionID)
	}
	if len(second.Scopes) != 1 || second.Scopes[0] != "prod" {
		t.Fatalf("cached subject Scopes mutated to %v", second.Scopes)
	}
	if !second.Can(authz.PermKeyWrite) {
		t.Fatal("cached subject lost key.write after first caller called Restrict")
	}

	// Advance fake clock past TTL and verify fresh reload happens.
	nowMu.Lock()
	now = t0.Add(16 * time.Second)
	nowMu.Unlock()

	if _, err := u.LoadSubject(context.Background(), tenantID, userID); err != nil {
		t.Fatalf("post-expiry LoadSubject: %v", err)
	}
	if loads.Load() != 2 {
		t.Fatalf("loads after TTL expiry = %d, want 2", loads.Load())
	}
}

func TestLoadSubjectDoesNotCacheErrors(t *testing.T) {
	u := NewUsers(nil)
	wantErr := errors.New("db hiccup")
	var loads atomic.Int32

	u.loadSubjectDB = func(_ context.Context, tid, uid uuid.UUID) (*authz.Subject, error) {
		if loads.Add(1) == 1 {
			return nil, wantErr
		}
		return authz.NewSubject(uid, tid, "bob", []authz.Permission{authz.PermKeyRead}, nil, nil), nil
	}

	tenantID, userID := uuid.New(), uuid.New()
	if _, err := u.LoadSubject(context.Background(), tenantID, userID); !errors.Is(err, wantErr) {
		t.Fatalf("first err = %v, want %v", err, wantErr)
	}
	subj, err := u.LoadSubject(context.Background(), tenantID, userID)
	if err != nil {
		t.Fatalf("second LoadSubject err = %v", err)
	}
	if !subj.Can(authz.PermKeyRead) || loads.Load() != 2 {
		t.Fatalf("unexpected loads=%d or missing permission", loads.Load())
	}
}

func TestSubjectCacheInvalidationScopes(t *testing.T) {
	u := NewUsers(nil)
	t1, t2 := uuid.New(), uuid.New()
	u1, u2 := uuid.New(), uuid.New()
	var loads atomic.Int32

	u.loadSubjectDB = func(_ context.Context, tid, uid uuid.UUID) (*authz.Subject, error) {
		loads.Add(1)
		return authz.NewSubject(uid, tid, "user", []authz.Permission{authz.PermKeyRead}, nil, nil), nil
	}

	for _, pair := range []subjectCacheKey{{t1, u1}, {t1, u2}, {t2, u2}} {
		if _, err := u.LoadSubject(context.Background(), pair.tenantID, pair.userID); err != nil {
			t.Fatal(err)
		}
	}
	if loads.Load() != 3 {
		t.Fatalf("initial loads = %d, want 3", loads.Load())
	}

	// Invalidating u1 drops only u1; u2 in t1 and t2 remain cached.
	u.InvalidateSubject(u1)
	if _, err := u.LoadSubject(context.Background(), t1, u2); err != nil {
		t.Fatal(err)
	}
	if _, err := u.LoadSubject(context.Background(), t2, u2); err != nil {
		t.Fatal(err)
	}
	if loads.Load() != 3 {
		t.Fatalf("loads after unaffected reads = %d, want 3", loads.Load())
	}
	if _, err := u.LoadSubject(context.Background(), t1, u1); err != nil {
		t.Fatal(err)
	}
	if loads.Load() != 4 {
		t.Fatalf("loads after invalidated u1 read = %d, want 4", loads.Load())
	}

	// Invalidating t1 evicts t1/u1 and t1/u2 while sparing t2/u2.
	u.InvalidateTenantSubjects(t1)
	if _, err := u.LoadSubject(context.Background(), t2, u2); err != nil {
		t.Fatal(err)
	}
	if loads.Load() != 4 {
		t.Fatalf("t2/u2 should stay cached, loads = %d", loads.Load())
	}
	if _, err := u.LoadSubject(context.Background(), t1, u2); err != nil {
		t.Fatal(err)
	}
	if loads.Load() != 5 {
		t.Fatalf("t1/u2 should reload after tenant invalidation, loads = %d", loads.Load())
	}
}

func TestLoadSubjectConcurrentAccess(t *testing.T) {
	u := NewUsers(nil)
	tenantID := uuid.New()
	userID := uuid.New()

	u.loadSubjectDB = func(_ context.Context, tid, uid uuid.UUID) (*authz.Subject, error) {
		s := authz.NewSubject(uid, tid, "concurrent", []authz.Permission{authz.PermKeyRead, authz.PermKeyWrite}, nil, nil)
		s.Scopes = []string{"prod"}
		return s, nil
	}

	var wg sync.WaitGroup
	for g := range 16 {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			for i := range 50 {
				subj, err := u.LoadSubject(context.Background(), tenantID, userID)
				if err != nil {
					t.Errorf("LoadSubject error: %v", err)
					return
				}
				sid := uuid.New()
				subj.SessionID = &sid
				subj.Scopes[0] = "mutated"
				subj.Restrict([]authz.Permission{authz.PermKeyRead})
				if (worker+i)%10 == 0 {
					u.InvalidateSubject(userID)
				}
			}
		}(g)
	}
	wg.Wait()
}
