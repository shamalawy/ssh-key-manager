package service

import (
	"strings"
	"testing"

	"github.com/shamalawy/ssh-key-manager/backend/internal/auth"
)

func TestConsumeRecoveryCode(t *testing.T) {
	codes, err := auth.GenerateRecoveryCodes(4)
	if err != nil {
		t.Fatalf("GenerateRecoveryCodes: %v", err)
	}
	hashes := hashRecoveryCodes(codes)

	remaining, ok := consumeRecoveryCode(hashes, codes[1])
	if !ok {
		t.Fatal("expected valid recovery code to verify")
	}
	if len(remaining) != 3 {
		t.Fatalf("expected 3 remaining codes, got %d", len(remaining))
	}

	// Reusing a consumed code must fail.
	if _, ok := consumeRecoveryCode(remaining, codes[1]); ok {
		t.Fatal("expected consumed recovery code to be rejected on reuse")
	}

	// Uppercase, surrounding whitespace, and omitted hyphen should all normalize and verify.
	noHyphen := strings.ToUpper(codes[2][:5] + codes[2][6:])
	remaining2, ok := consumeRecoveryCode(remaining, "  "+noHyphen+" \n")
	if !ok {
		t.Fatal("expected whitespace/no-hyphen recovery code to verify")
	}
	if len(remaining2) != 2 {
		t.Fatalf("expected 2 remaining codes, got %d", len(remaining2))
	}

	// Wrong code and empty stored slice must fail.
	if _, ok := consumeRecoveryCode(remaining2, "wrong-codes"); ok {
		t.Fatal("expected wrong recovery code to be rejected")
	}
	if _, ok := consumeRecoveryCode(nil, codes[0]); ok {
		t.Fatal("expected empty stored hashes to reject")
	}
}
