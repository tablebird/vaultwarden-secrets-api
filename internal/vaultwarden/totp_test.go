package vaultwarden

import (
	"errors"
	"strings"
	"testing"
	"time"
)

// RFC 6238 appendix B uses ASCII keys of 20, 32 and 64 bytes for SHA-1,
// SHA-256 and SHA-512 respectively.
const (
	rfcSecret    = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
	rfcSecret256 = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZA"
	rfcSecret512 = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNA"
)

func TestGenerateTOTP_RFC6238Vectors(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		seed     string
		at       int64
		want     string
		wantLeft int
	}{
		{"sha1 plain base32 defaults to 6 digits", rfcSecret, 59, "287082", 1},
		{"sha1 otpauth uri", "otpauth://totp/Test:alice@example.com?secret=" + rfcSecret + "&issuer=Test&digits=8&period=30", 59, "94287082", 1},
		{"sha1 later step", "otpauth://totp/Test:alice@example.com?secret=" + rfcSecret + "&digits=8&period=30", 1111111109, "07081804", 1},
		{"sha1 another step", "otpauth://totp/Test:alice@example.com?secret=" + rfcSecret + "&digits=8&period=30", 1234567890, "89005924", 30},
		{"sha256", "otpauth://totp/Test:alice@example.com?secret=" + rfcSecret256 + "&algorithm=SHA256&digits=8&period=30", 59, "46119246", 1},
		{"sha512", "otpauth://totp/Test:alice@example.com?secret=" + rfcSecret512 + "&algorithm=SHA512&digits=8&period=30", 59, "90693936", 1},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := GenerateTOTP(tt.seed, time.Unix(tt.at, 0).UTC())
			if err != nil {
				t.Fatalf("GenerateTOTP: %v", err)
			}
			if got.Code != tt.want {
				t.Errorf("code = %q, want %q", got.Code, tt.want)
			}
			if got.Period != 30 {
				t.Errorf("period = %d, want 30", got.Period)
			}
			if got.Remaining != tt.wantLeft {
				t.Errorf("remaining = %d, want %d", got.Remaining, tt.wantLeft)
			}
			if got.Steam {
				t.Error("standard seed must not be reported as Steam")
			}
		})
	}
}

func TestGenerateTOTP_Defaults(t *testing.T) {
	t.Parallel()

	got, err := GenerateTOTP(rfcSecret, time.Unix(59, 0).UTC())
	if err != nil {
		t.Fatalf("GenerateTOTP: %v", err)
	}
	// RFC 6238 SHA-1, 6 digits, 30 second period.
	if got.Code != "287082" {
		t.Errorf("code = %q, want 287082", got.Code)
	}
}

func TestGenerateTOTP_Steam(t *testing.T) {
	t.Parallel()

	seed := "steam://" + rfcSecret
	got, err := GenerateTOTP(seed, time.Unix(59, 0).UTC())
	if err != nil {
		t.Fatalf("GenerateTOTP: %v", err)
	}
	if !got.Steam {
		t.Error("steam:// seed must be reported as Steam")
	}
	if len(got.Code) != 5 {
		t.Fatalf("code = %q, want 5 characters", got.Code)
	}
	for _, r := range got.Code {
		if !strings.ContainsRune(steamAlphabet, r) {
			t.Errorf("code %q contains invalid Steam character %q", got.Code, r)
		}
	}

	again, err := GenerateTOTP(seed, time.Unix(59, 0).UTC())
	if err != nil || again.Code != got.Code {
		t.Errorf("same timestamp produced %q/%v then %q/%v", got.Code, err, again.Code, err)
	}
}

func TestGenerateTOTP_Errors(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		seed     string
		wantErr  string
		isNoTOTP bool
	}{
		{"empty", "", "", true},
		{"invalid base32", "not!base32", "decode TOTP secret", false},
		{"unsupported algorithm", "otpauth://totp/x?secret=" + rfcSecret + "&algorithm=MD5", "unsupported TOTP algorithm", false},
		{"unsupported otpauth type", "otpauth://hotp/x?secret=" + rfcSecret, "unsupported otpauth type", false},
		{"bad period", "otpauth://totp/x?secret=" + rfcSecret + "&period=0", "TOTP period", false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			_, err := GenerateTOTP(tt.seed, time.Unix(59, 0).UTC())
			if err == nil {
				t.Fatal("expected error")
			}
			if tt.isNoTOTP && !errors.Is(err, ErrNoTOTP) {
				t.Errorf("error = %v, want ErrNoTOTP", err)
			}
			if tt.wantErr != "" && !strings.Contains(err.Error(), tt.wantErr) {
				t.Errorf("error = %q, want substring %q", err.Error(), tt.wantErr)
			}
		})
	}
}
