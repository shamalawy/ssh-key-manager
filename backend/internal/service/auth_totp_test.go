package service

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/shamalawy/ssh-key-manager/backend/internal/auth"
	"github.com/shamalawy/ssh-key-manager/backend/internal/authz"
	"github.com/shamalawy/ssh-key-manager/backend/internal/store"
)

type fakeAuthUserStore struct {
	user         *store.User
	setTOTPCalls int
	lastSecret   string
	lastEnrolled bool
}

func (f *fakeAuthUserStore) Get(context.Context, uuid.UUID, uuid.UUID) (*store.User, error) {
	u := *f.user
	return &u, nil
}

func (f *fakeAuthUserStore) SetTOTP(_ context.Context, _ uuid.UUID, secret string, enrolled bool, _ []string) error {
	f.setTOTPCalls++
	f.lastSecret = secret
	f.lastEnrolled = enrolled
	f.user.TOTPSecret = secret
	f.user.TOTPEnrolled = enrolled
	return nil
}

func (f *fakeAuthUserStore) GetByUsername(context.Context, uuid.UUID, string) (*store.User, error) {
	return nil, store.ErrNotFound
}
func (f *fakeAuthUserStore) RecordFailedLogin(context.Context, uuid.UUID, int, time.Duration) error {
	return nil
}
func (f *fakeAuthUserStore) SetPassword(context.Context, uuid.UUID, string) error { return nil }
func (f *fakeAuthUserStore) SetRecoveryCodes(context.Context, uuid.UUID, []string) error {
	return nil
}
func (f *fakeAuthUserStore) RecordLogin(context.Context, uuid.UUID) error { return nil }
func (f *fakeAuthUserStore) LoadSubject(context.Context, uuid.UUID, uuid.UUID) (*authz.Subject, error) {
	return nil, nil
}
func (f *fakeAuthUserStore) RoleNamesFor(context.Context, uuid.UUID) ([]string, error) {
	return nil, nil
}
func (f *fakeAuthUserStore) List(context.Context, uuid.UUID) ([]store.User, error) { return nil, nil }
func (f *fakeAuthUserStore) EnsureSystemRoles(context.Context, uuid.UUID) error    { return nil }
func (f *fakeAuthUserStore) Create(context.Context, *store.User) (*store.User, error) {
	return nil, nil
}
func (f *fakeAuthUserStore) GetRoleByName(context.Context, uuid.UUID, string) (*store.Role, error) {
	return nil, nil
}
func (f *fakeAuthUserStore) GrantRole(context.Context, uuid.UUID, uuid.UUID) error { return nil }

func TestEnrolTOTPRefusesWhenAlreadyEnrolled(t *testing.T) {
	userID := uuid.New()
	users := &fakeAuthUserStore{
		user: &store.User{
			ID:           userID,
			TenantID:     store.DefaultTenantID,
			Username:     "alice",
			TOTPSecret:   "EXISTINGSECRET",
			TOTPEnrolled: true,
		},
	}
	svc := &AuthService{users: users}
	subject := authz.NewSubject(userID, store.DefaultTenantID, "alice", nil, nil, nil)

	_, _, _, err := svc.EnrolTOTP(context.Background(), subject, "SKM")
	if !errors.Is(err, ErrTOTPAlreadyEnrolled) {
		t.Fatalf("EnrolTOTP() err = %v, want ErrTOTPAlreadyEnrolled", err)
	}
	if users.setTOTPCalls != 0 {
		t.Fatalf("SetTOTP was called %d time(s), want 0", users.setTOTPCalls)
	}
	if !users.user.TOTPEnrolled || users.user.TOTPSecret != "EXISTINGSECRET" {
		t.Fatalf("existing TOTP enrolment was modified: enrolled=%v secret=%q",
			users.user.TOTPEnrolled, users.user.TOTPSecret)
	}

	if err := svc.ConfirmTOTP(context.Background(), subject, "000000"); !errors.Is(err, ErrTOTPAlreadyEnrolled) {
		t.Fatalf("ConfirmTOTP() err = %v, want ErrTOTPAlreadyEnrolled", err)
	}
}

func TestEnrolTOTPAllowedWhenNotEnrolled(t *testing.T) {
	userID := uuid.New()
	users := &fakeAuthUserStore{
		user: &store.User{
			ID:           userID,
			TenantID:     store.DefaultTenantID,
			Username:     "bob",
			TOTPEnrolled: false,
		},
	}
	svc := &AuthService{users: users}
	subject := authz.NewSubject(userID, store.DefaultTenantID, "bob", nil, nil, nil)

	secret, uri, codes, err := svc.EnrolTOTP(context.Background(), subject, "SKM")
	if err != nil {
		t.Fatalf("EnrolTOTP() unexpected error: %v", err)
	}
	if secret == "" || uri == "" || len(codes) == 0 {
		t.Fatalf("expected non-empty secret/uri/codes, got secret=%q uri=%q codes=%d", secret, uri, len(codes))
	}
	if users.setTOTPCalls != 1 || users.lastEnrolled {
		t.Fatalf("SetTOTP calls=%d enrolled=%v, want 1 and false", users.setTOTPCalls, users.lastEnrolled)
	}

	code, err := auth.TOTPCode(secret, time.Now())
	if err != nil {
		t.Fatalf("TOTPCode: %v", err)
	}
	if err := svc.ConfirmTOTP(context.Background(), subject, code); err != nil {
		t.Fatalf("ConfirmTOTP: %v", err)
	}
	if !users.user.TOTPEnrolled {
		t.Fatal("expected TOTPEnrolled to become true after ConfirmTOTP")
	}
}
