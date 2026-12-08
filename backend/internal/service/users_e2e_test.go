package service

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/shamalawy/ssh-key-manager/backend/internal/audit"
	"github.com/shamalawy/ssh-key-manager/backend/internal/auth"
	"github.com/shamalawy/ssh-key-manager/backend/internal/authz"
	"github.com/shamalawy/ssh-key-manager/backend/internal/dbtest"
	"github.com/shamalawy/ssh-key-manager/backend/internal/store"
)

// Account administration against a real database.
//
// The guards here are the console's version of the lockout guards the rest of
// the product applies to hosts: the ways an administrator can accidentally
// remove their own or everyone's access.

func TestCreateRejectsAnUnknownRoleWithoutLeavingAnAccount(t *testing.T) {
	// A rejected create used to insert the account, then fail on the role
	// grant, leaving a user nobody had a password for sitting in the table.
	h := newUserHarness(t)

	before := h.count(t)
	_, err := h.svc.Create(t.Context(), h.admin, CreateUserRequest{
		Username: "ghost", Password: "a-perfectly-long-password", Roles: []string{"wizard"},
	})
	if err == nil {
		t.Fatal("Create accepted a role that does not exist")
	}
	if !strings.Contains(err.Error(), "wizard") {
		t.Errorf("the error should name the role: %v", err)
	}

	if after := h.count(t); after != before {
		t.Errorf("a rejected create left %d account(s) behind", after-before)
	}
}

func TestCreateRejectsAShortPassword(t *testing.T) {
	h := newUserHarness(t)

	_, err := h.svc.Create(t.Context(), h.admin, CreateUserRequest{
		Username: "brief", Password: "short",
	})
	if err == nil {
		t.Fatal("Create accepted a five-character password")
	}
	if h.exists(t, "brief") {
		t.Error("a rejected create left the account behind")
	}
}

func TestTheLastAdministratorCannotBeRemoved(t *testing.T) {
	// Reaching this guard needs an actor who can edit users without being an
	// administrator, which is what a per-user permission override produces. The
	// self-checks catch the ordinary cases first, so without an override the
	// guard is unreachable — and that is precisely why it is worth a test: the
	// day someone grants user.write to a custom role, it is the only thing
	// standing between a tidy-up and an install nobody can administer.
	h := newUserHarness(t)

	deputy, err := h.svc.Create(t.Context(), h.admin, CreateUserRequest{
		Username: "deputy", Password: "a-sufficiently-long-password",
		Roles: []string{authz.RoleOperator},
	})
	if err != nil {
		t.Fatal(err)
	}

	subject := authz.NewSubject(deputy.ID, store.DefaultTenantID, "deputy",
		[]authz.Permission{authz.PermUserRead, authz.PermUserWrite}, nil, nil)
	subject.MFAVerifiedAt = time.Now()

	// Demoting the only administrator.
	_, err = h.svc.Update(t.Context(), subject, h.admin.UserID, UpdateUserRequest{
		Roles: &[]string{authz.RoleViewer},
	})
	if err == nil {
		t.Fatal("the only administrator was demoted, locking everyone out of administration")
	}
	if !strings.Contains(err.Error(), "only active administrator") {
		t.Errorf("the refusal should explain itself: %v", err)
	}

	// Deactivating and deleting are the same hole by another route.
	inactive := false
	if _, err := h.svc.Update(t.Context(), subject, h.admin.UserID, UpdateUserRequest{
		Active: &inactive,
	}); err == nil {
		t.Error("the only administrator was deactivated")
	}
	if err := h.svc.Delete(t.Context(), subject, h.admin.UserID); err == nil {
		t.Error("the only administrator was deleted")
	}

	// With a second administrator in place, the same call is allowed.
	second, err := h.svc.Create(t.Context(), h.admin, CreateUserRequest{
		Username: "second-admin", Password: "another-long-password",
		Roles: []string{authz.RoleAdmin},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.svc.Update(t.Context(), subject, second.ID, UpdateUserRequest{
		Roles: &[]string{authz.RoleViewer},
	}); err != nil {
		t.Fatalf("demoting one of two administrators should be allowed: %v", err)
	}
}

func TestYouCannotDemoteOrDeactivateYourself(t *testing.T) {
	h := newUserHarness(t)

	if _, err := h.svc.Update(t.Context(), h.admin, h.admin.UserID, UpdateUserRequest{
		Roles: &[]string{authz.RoleViewer},
	}); err == nil {
		t.Error("an administrator demoted themselves")
	}

	inactive := false
	if _, err := h.svc.Update(t.Context(), h.admin, h.admin.UserID, UpdateUserRequest{
		Active: &inactive,
	}); err == nil {
		t.Error("an administrator deactivated themselves")
	}

	if err := h.svc.Delete(t.Context(), h.admin, h.admin.UserID); err == nil {
		t.Error("an administrator deleted themselves")
	}
}

func TestATokenCannotExceedItsOwnersRights(t *testing.T) {
	h := newUserHarness(t)

	viewer, err := h.svc.Create(t.Context(), h.admin, CreateUserRequest{
		Username: "read-only", Password: "yet-another-long-password",
		Roles: []string{authz.RoleViewer},
	})
	if err != nil {
		t.Fatal(err)
	}
	subject := h.subjectFor(t, viewer.ID)

	// A viewer can mint nothing, so the admin mints on their behalf — and the
	// permission the viewer does not hold is refused rather than trimmed.
	_, _, err = h.svc.CreateToken(t.Context(), h.admin, CreateTokenRequest{
		Name: "escalation", UserID: viewer.ID.String(),
		Permissions: []string{string(authz.PermKeyReveal)},
	})
	if err == nil {
		t.Fatal("a token was minted carrying a permission its owner does not hold")
	}
	if !strings.Contains(err.Error(), "key.reveal") {
		t.Errorf("the refusal should name the permission: %v", err)
	}

	// A permission the owner does hold is fine.
	_, secret, err := h.svc.CreateToken(t.Context(), h.admin, CreateTokenRequest{
		Name: "reading", UserID: viewer.ID.String(),
		Permissions: []string{string(authz.PermKeyRead)},
	})
	if err != nil {
		t.Fatalf("minting a token within the owner's rights: %v", err)
	}
	if !strings.HasPrefix(secret, TokenPrefix) {
		t.Errorf("token %q does not carry the recognisable prefix", secret[:8])
	}
	_ = subject
}

func TestResetTOTPRefusesYourOwnAccount(t *testing.T) {
	// Clearing a second factor is the one administrative action that reduces
	// security outright, so it always involves a second person.
	h := newUserHarness(t)

	if err := h.svc.ResetTOTP(t.Context(), h.admin, h.admin.UserID); err == nil {
		t.Fatal("an administrator cleared their own second factor through the admin path")
	}
}

func TestEnrolTOTPDBGuardAndDisableRoundTrip(t *testing.T) {
	h := newUserHarness(t)
	ctx := t.Context()

	created, err := h.svc.Create(ctx, h.admin, CreateUserRequest{
		Username: "mfa-user", Password: "initial-long-password", Roles: []string{authz.RoleViewer},
	})
	if err != nil {
		t.Fatal(err)
	}
	subj := h.subjectFor(t, created.ID)

	secret, _, _, err := h.auth.EnrolTOTP(ctx, subj, "SKM")
	if err != nil {
		t.Fatalf("initial EnrolTOTP: %v", err)
	}
	code, err := auth.TOTPCode(secret, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if err := h.auth.ConfirmTOTP(ctx, subj, code); err != nil {
		t.Fatalf("ConfirmTOTP: %v", err)
	}

	// Re-enrolling while already enrolled must fail and preserve the existing secret.
	if _, _, _, err := h.auth.EnrolTOTP(ctx, subj, "SKM"); !errors.Is(err, ErrTOTPAlreadyEnrolled) {
		t.Fatalf("re-enrol err = %v, want ErrTOTPAlreadyEnrolled", err)
	}
	u, err := h.users.Get(ctx, store.DefaultTenantID, created.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !u.TOTPEnrolled || u.TOTPSecret != secret {
		t.Fatalf("enrolment was overwritten: enrolled=%v secret=%q", u.TOTPEnrolled, u.TOTPSecret)
	}

	// Disabling with proof of possession allows enrolling again.
	if err := h.auth.DisableTOTP(ctx, subj, code); err != nil {
		t.Fatalf("DisableTOTP: %v", err)
	}
	if _, _, _, err := h.auth.EnrolTOTP(ctx, subj, "SKM"); err != nil {
		t.Fatalf("EnrolTOTP after disable: %v", err)
	}
}

func TestSetPasswordRevokesSessionsAndListRevokeSessions(t *testing.T) {
	h := newUserHarness(t)
	ctx := t.Context()

	user1, err := h.svc.Create(ctx, h.admin, CreateUserRequest{
		Username: "alice", Password: "alice-initial-password", Roles: []string{authz.RoleViewer},
	})
	if err != nil {
		t.Fatal(err)
	}
	user2, err := h.svc.Create(ctx, h.admin, CreateUserRequest{
		Username: "bob", Password: "bob-initial-password", Roles: []string{authz.RoleViewer},
	})
	if err != nil {
		t.Fatal(err)
	}

	sess1, err := h.auth.Login(ctx, store.DefaultTenantID, LoginRequest{
		Username: "alice", Password: "alice-initial-password", IPAddress: "203.0.113.10", UserAgent: "browser-1",
	})
	if err != nil {
		t.Fatal(err)
	}
	sess2, err := h.auth.Login(ctx, store.DefaultTenantID, LoginRequest{
		Username: "alice", Password: "alice-initial-password", IPAddress: "203.0.113.20", UserAgent: "browser-2",
	})
	if err != nil {
		t.Fatal(err)
	}
	bobSess, err := h.auth.Login(ctx, store.DefaultTenantID, LoginRequest{
		Username: "bob", Password: "bob-initial-password", IPAddress: "203.0.113.30", UserAgent: "bob-browser",
	})
	if err != nil {
		t.Fatal(err)
	}

	subj1, err := h.auth.Authenticate(ctx, sess1.Token)
	if err != nil {
		t.Fatal(err)
	}
	bobSubj, err := h.auth.Authenticate(ctx, bobSess.Token)
	if err != nil {
		t.Fatal(err)
	}

	// ListSessions marks only the caller's session as Current.
	aliceSessions, err := h.auth.ListSessions(ctx, subj1)
	if err != nil {
		t.Fatalf("ListSessions: %v", err)
	}
	if len(aliceSessions) != 2 {
		t.Fatalf("got %d sessions, want 2", len(aliceSessions))
	}
	currentCount := 0
	var sess2ID uuid.UUID
	for _, s := range aliceSessions {
		if s.Current {
			currentCount++
			if s.ID != *subj1.SessionID {
				t.Errorf("Current session ID = %s, want %s", s.ID, *subj1.SessionID)
			}
		} else {
			sess2ID = s.ID
		}
	}
	if currentCount != 1 {
		t.Fatalf("currentCount = %d, want 1", currentCount)
	}

	// Cannot revoke another user's session.
	if err := h.auth.RevokeSession(ctx, subj1, *bobSubj.SessionID); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("cross-user RevokeSession err = %v, want store.ErrNotFound", err)
	}

	// Self password change keeps current session valid and revokes sess2.
	if err := h.svc.SetPassword(ctx, subj1, user1.ID, "alice-initial-password", "alice-new-password", false); err != nil {
		t.Fatalf("self SetPassword: %v", err)
	}
	if _, err := h.auth.Authenticate(ctx, sess1.Token); err != nil {
		t.Errorf("current session should remain valid after self password change: %v", err)
	}
	if _, err := h.auth.Authenticate(ctx, sess2.Token); !errors.Is(err, ErrSessionInvalid) {
		t.Errorf("other session got %v, want ErrSessionInvalid", err)
	}

	// Open another session, then revoke it explicitly via RevokeSession.
	sess3, err := h.auth.Login(ctx, store.DefaultTenantID, LoginRequest{
		Username: "alice", Password: "alice-new-password", IPAddress: "203.0.113.40", UserAgent: "browser-3",
	})
	if err != nil {
		t.Fatal(err)
	}
	subj3, err := h.auth.Authenticate(ctx, sess3.Token)
	if err != nil {
		t.Fatal(err)
	}
	if err := h.auth.RevokeSession(ctx, subj1, *subj3.SessionID); err != nil {
		t.Fatalf("RevokeSession: %v", err)
	}
	if _, err := h.auth.Authenticate(ctx, sess3.Token); !errors.Is(err, ErrSessionInvalid) {
		t.Errorf("revoked session got %v, want ErrSessionInvalid", err)
	}

	// Admin reset revokes ALL active sessions for the target user (including sess1).
	if err := h.svc.SetPassword(ctx, h.admin, user1.ID, "", "alice-admin-reset-pw", true); err != nil {
		t.Fatalf("admin SetPassword: %v", err)
	}
	if _, err := h.auth.Authenticate(ctx, sess1.Token); !errors.Is(err, ErrSessionInvalid) {
		t.Errorf("session after admin reset got %v, want ErrSessionInvalid", err)
	}

	// Unrelated user session stays untouched.
	if _, err := h.auth.Authenticate(ctx, bobSess.Token); err != nil {
		t.Errorf("other user %s session should remain valid: %v", user2.Username, err)
	}
	_ = sess2ID
}

func TestLoadSubjectCacheInvalidatedOnRoleAndPasswordUpdate(t *testing.T) {
	h := newUserHarness(t)
	ctx := t.Context()

	user, err := h.svc.Create(ctx, h.admin, CreateUserRequest{
		Username:     "cached-user",
		Password:     "cached-user-initial-pw",
		Roles:        []string{authz.RoleViewer},
		MustChangePW: true,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Prime the cache via LoadSubject.
	first, err := h.users.LoadSubject(ctx, store.DefaultTenantID, user.ID)
	if err != nil {
		t.Fatalf("first LoadSubject: %v", err)
	}
	if first.Can(authz.PermKeyWrite) {
		t.Fatal("viewer should not hold key.write initially")
	}
	if !first.MustChangePassword {
		t.Fatal("expected MustChangePassword=true initially")
	}

	// Granting engineer role via UserService must invalidate the cache immediately.
	if _, err := h.svc.Update(ctx, h.admin, user.ID, UpdateUserRequest{
		Roles: &[]string{authz.RoleEngineer},
	}); err != nil {
		t.Fatalf("Update roles: %v", err)
	}

	afterRole, err := h.users.LoadSubject(ctx, store.DefaultTenantID, user.ID)
	if err != nil {
		t.Fatalf("LoadSubject after role update: %v", err)
	}
	if !afterRole.Can(authz.PermKeyWrite) {
		t.Fatal("cached subject was not invalidated after role update")
	}

	// Self-service password change clears must_change_pw and invalidates cache.
	if err := h.svc.SetPassword(ctx, afterRole, user.ID, "cached-user-initial-pw", "cached-user-updated-pw", false); err != nil {
		t.Fatalf("SetPassword: %v", err)
	}
	afterPW, err := h.users.LoadSubject(ctx, store.DefaultTenantID, user.ID)
	if err != nil {
		t.Fatalf("LoadSubject after SetPassword: %v", err)
	}
	if afterPW.MustChangePassword {
		t.Fatal("cached subject still had MustChangePassword=true after SetPassword")
	}
}

// ------------------------------------------------------------- harness ---

type userHarness struct {
	svc   *UserService
	auth  *AuthService
	users *store.Users
	admin *authz.Subject
}

// newUserHarness wires account administration against a live database. No sshd
// is involved: none of this touches a host.
func newUserHarness(t *testing.T) *userHarness {
	t.Helper()
	pool := dbtest.New(t)

	users := store.NewUsers(pool)
	if err := users.EnsureSystemRoles(context.Background(), store.DefaultTenantID); err != nil {
		t.Fatalf("seeding system roles: %v", err)
	}

	auditLog := audit.New(pool)
	authSvc := NewAuthService(pool, users, auditLog, time.Hour)
	svc := NewUserService(users, store.NewTokens(pool), auditLog)
	svc.SetSessionRevoker(authSvc)

	h := &userHarness{
		svc:   svc,
		auth:  authSvc,
		users: users,
	}

	// A real administrator row with a real role grant, because the guards under
	// test work by counting administrators.
	admin, err := users.Create(context.Background(), &store.User{
		Username: "root-admin", DisplayName: "Root", PasswordHash: "unused-in-tests", Active: true,
	})
	if err != nil {
		t.Fatalf("creating the administrator: %v", err)
	}
	role, err := users.GetRoleByName(context.Background(), store.DefaultTenantID, authz.RoleAdmin)
	if err != nil {
		t.Fatal(err)
	}
	if err := users.GrantRole(context.Background(), admin.ID, role.ID); err != nil {
		t.Fatal(err)
	}

	h.admin = h.subjectFor(t, admin.ID)
	return h
}

// subjectFor loads a subject the way a request would, so the permissions under
// test are the ones the server would actually resolve.
func (h *userHarness) subjectFor(t *testing.T, id uuid.UUID) *authz.Subject {
	t.Helper()

	subject, err := h.users.LoadSubject(context.Background(), store.DefaultTenantID, id)
	if err != nil {
		t.Fatalf("loading subject: %v", err)
	}
	subject.MFAVerifiedAt = time.Now()
	return subject
}

func (h *userHarness) count(t *testing.T) int {
	t.Helper()
	users, err := h.users.List(t.Context(), store.DefaultTenantID)
	if err != nil {
		t.Fatal(err)
	}
	return len(users)
}

func (h *userHarness) exists(t *testing.T, username string) bool {
	t.Helper()
	users, err := h.users.List(t.Context(), store.DefaultTenantID)
	if err != nil {
		t.Fatal(err)
	}
	for _, u := range users {
		if u.Username == username {
			return true
		}
	}
	return false
}
