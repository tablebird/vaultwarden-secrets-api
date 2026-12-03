package vaultwarden

import (
	"crypto/hmac"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base32"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// ErrNoTOTP reports that a vault item has no TOTP seed configured.
var ErrNoTOTP = errors.New("item has no TOTP secret")

// TOTPCode is a freshly generated code plus the metadata a caller needs to
// know how long it stays valid.
type TOTPCode struct {
	Code      string
	Period    int
	Remaining int
	Steam     bool
}

// steamAlphabet is the character set Steam Guard codes use instead of digits.
const steamAlphabet = "23456789BCDFGHJKMNPQRTVWXY"

// GenerateTOTP derives a code from a decrypted Bitwarden login.totp value.
// Accepted forms:
//   - plain base32 secret (optionally with '=' padding)
//   - otpauth://totp/... URI with secret, algorithm, digits and period params
//   - steam://<base32 secret> for Steam Guard codes
//
// Defaults follow RFC 6238 / common authenticator behaviour: SHA-1, 6 digits,
// 30 second period. The code is computed for `at`; callers normally pass
// time.Now().
func GenerateTOTP(raw string, at time.Time) (TOTPCode, error) {
	secret, digits, period, newHash, steam, err := parseTOTPSeed(raw)
	if err != nil {
		return TOTPCode{}, err
	}

	key, err := decodeBase32Secret(secret)
	if err != nil {
		return TOTPCode{}, fmt.Errorf("decode TOTP secret: %w", err)
	}

	counter := uint64(at.Unix() / int64(period))
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], counter)

	mac := hmac.New(newHash, key)
	_, _ = mac.Write(msg[:])
	sum := mac.Sum(nil)

	offset := int(sum[len(sum)-1] & 0x0f)
	if offset+4 > len(sum) {
		return TOTPCode{}, errors.New("invalid TOTP HMAC output")
	}
	value := binary.BigEndian.Uint32(sum[offset:offset+4]) & 0x7fffffff

	code := ""
	if steam {
		var b strings.Builder
		for range digits {
			b.WriteByte(steamAlphabet[value%uint32(len(steamAlphabet))])
			value /= uint32(len(steamAlphabet))
		}
		code = b.String()
	} else {
		mod := uint32(1)
		for range digits {
			mod *= 10
		}
		code = fmt.Sprintf("%0*d", digits, value%mod)
	}

	remaining := period - int(at.Unix()%int64(period))
	return TOTPCode{Code: code, Period: period, Remaining: remaining, Steam: steam}, nil
}

func parseTOTPSeed(raw string) (secret string, digits, period int, newHash func() hash.Hash, steam bool, err error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", 0, 0, nil, false, ErrNoTOTP
	}

	digits, period, newHash = 6, 30, sha1.New

	switch {
	case strings.HasPrefix(strings.ToLower(raw), "steam://"):
		steam = true
		digits = 5
		secret = strings.TrimSpace(raw[len("steam://"):])
		// Tolerate otpauth-style query parameters after the secret.
		if i := strings.IndexByte(secret, '?'); i >= 0 {
			u, parseErr := url.Parse(raw)
			if parseErr != nil {
				return "", 0, 0, nil, false, fmt.Errorf("parse steam TOTP URI: %w", parseErr)
			}
			secret = u.Query().Get("secret")
		}
	default:
		u, parseErr := url.Parse(raw)
		if parseErr == nil && strings.EqualFold(u.Scheme, "otpauth") {
			if !strings.EqualFold(u.Host, "totp") {
				return "", 0, 0, nil, false, fmt.Errorf("unsupported otpauth type %q", u.Host)
			}
			q := u.Query()
			secret = q.Get("secret")
			if v := strings.TrimSpace(q.Get("algorithm")); v != "" {
				newHash, err = totpHash(v)
				if err != nil {
					return "", 0, 0, nil, false, err
				}
			}
			if v := strings.TrimSpace(q.Get("digits")); v != "" {
				digits, err = strconv.Atoi(v)
				if err != nil {
					return "", 0, 0, nil, false, fmt.Errorf("invalid TOTP digits %q: %w", v, err)
				}
			}
			if v := strings.TrimSpace(q.Get("period")); v != "" {
				period, err = strconv.Atoi(v)
				if err != nil {
					return "", 0, 0, nil, false, fmt.Errorf("invalid TOTP period %q: %w", v, err)
				}
			}
		} else {
			secret = raw
		}
	}

	secret = strings.TrimSpace(secret)
	if secret == "" {
		return "", 0, 0, nil, false, errors.New("TOTP secret is empty")
	}
	if digits < 1 || digits > 10 {
		return "", 0, 0, nil, false, fmt.Errorf("TOTP digits must be between 1 and 10, got %d", digits)
	}
	if period <= 0 || period > 300 {
		return "", 0, 0, nil, false, fmt.Errorf("TOTP period must be between 1 and 300 seconds, got %d", period)
	}
	return secret, digits, period, newHash, steam, nil
}

func totpHash(name string) (func() hash.Hash, error) {
	switch strings.ToUpper(strings.TrimSpace(name)) {
	case "SHA1":
		return sha1.New, nil
	case "SHA256":
		return sha256.New, nil
	case "SHA512":
		return sha512.New, nil
	default:
		return nil, fmt.Errorf("unsupported TOTP algorithm %q", name)
	}
}

func decodeBase32Secret(s string) ([]byte, error) {
	s = strings.ToUpper(strings.TrimSpace(s))
	s = strings.TrimRight(s, "=")
	s = strings.ReplaceAll(s, " ", "")
	if s == "" {
		return nil, errors.New("empty base32 secret")
	}
	key, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(s)
	if err != nil {
		return nil, fmt.Errorf("base32: %w", err)
	}
	return key, nil
}
