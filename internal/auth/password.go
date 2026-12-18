// Package auth holds the credential primitives of the console: argon2id
// password hashes, TOTP second factors, recovery codes and random tokens.
package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"runtime"
	"strings"
	"time"
	"unicode/utf8"

	"golang.org/x/crypto/argon2"
)

// Argon2id parameters (OWASP recommendation: m=64 MiB, t=3, p=4 is well
// above the minimum of m=19 MiB, t=2, p=1).
const (
	argonTime    = 3
	argonMemory  = 64 * 1024
	argonThreads = 4
	argonKeyLen  = 32
	saltLen      = 16
)

// hashSlots bounds the hashes computed at once: each takes 64 MiB, and a
// burst of sign-in requests (the hash runs before anything is known about
// the user) must not run the server out of memory; the rest wait.
var hashSlots = make(chan struct{}, max(2, min(4, runtime.NumCPU())))

// HashSlots is how many password hashes run at once.
func HashSlots() int { return cap(hashSlots) }

// slotWait is how long a sign-in waits for a hash slot before it gives up:
// a burst of sign-ins must not queue up so long that nobody, the
// administrator included, gets in.
var slotWait = 2 * time.Second

// ErrBusy: every hash slot stayed taken for slotWait (or the request ended
// first); the sign-in should be tried again in a moment.
var ErrBusy = errors.New("the server is busy; try again in a moment")

// idKey computes a hash in a slot; bounded waits for the slot at most
// slotWait and only as long as ctx lives.
func idKey(ctx context.Context, bounded bool, pw, salt []byte, t, m uint32, p uint8, n uint32) ([]byte, error) {
	select {
	case hashSlots <- struct{}{}:
	default:
		if !bounded {
			hashSlots <- struct{}{}
			break
		}
		wait := time.NewTimer(slotWait)
		defer wait.Stop()
		select {
		case hashSlots <- struct{}{}:
		case <-ctx.Done():
			return nil, ErrBusy
		case <-wait.C:
			return nil, ErrBusy
		}
	}
	defer func() { <-hashSlots }()
	return argon2.IDKey(pw, salt, t, m, p, n), nil
}

// MinPasswordLen is the shortest password the console accepts.
const MinPasswordLen = 12

// ErrWeakPassword is returned for passwords that are too short or too long.
var ErrWeakPassword = fmt.Errorf("the password must be between %d and 256 characters", MinPasswordLen)

// CheckPasswordPolicy validates a new password.
func CheckPasswordPolicy(pw string) error {
	if n := utf8.RuneCountInString(pw); n < MinPasswordLen || len(pw) > 256 {
		return ErrWeakPassword
	}
	return nil
}

// HashPassword returns an encoded argon2id hash in the PHC string format.
func HashPassword(pw string) (string, error) {
	salt := make([]byte, saltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	key, err := idKey(context.Background(), false, []byte(pw), salt, argonTime, argonMemory, argonThreads, argonKeyLen)
	if err != nil {
		return "", err
	}
	b64 := base64.RawStdEncoding
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s", argon2.Version, argonMemory, argonTime, argonThreads,
		b64.EncodeToString(salt), b64.EncodeToString(key)), nil
}

// VerifyPassword reports whether pw matches the encoded hash; it waits for
// a hash slot as long as it takes.
func VerifyPassword(encoded, pw string) (bool, error) {
	return verify(context.Background(), false, encoded, pw)
}

// VerifyPasswordContext is VerifyPassword for a sign-in: it waits for a
// hash slot at most about two seconds and only while ctx lives, else it
// returns ErrBusy.
func VerifyPasswordContext(ctx context.Context, encoded, pw string) (bool, error) {
	return verify(ctx, true, encoded, pw)
}

func verify(ctx context.Context, bounded bool, encoded, pw string) (bool, error) {
	parts := strings.Split(encoded, "$")
	if len(parts) != 6 || parts[1] != "argon2id" {
		return false, errors.New("unknown password hash format")
	}
	var v int
	var m uint32
	var t uint32
	var p uint8
	if _, err := fmt.Sscanf(parts[2], "v=%d", &v); err != nil || v != argon2.Version {
		return false, errors.New("unsupported argon2 version")
	}
	if _, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &m, &t, &p); err != nil || m == 0 || t == 0 || p == 0 || m > 1<<21 || t > 64 {
		return false, errors.New("bad argon2 parameters")
	}
	b64 := base64.RawStdEncoding
	salt, err := b64.DecodeString(parts[4])
	if err != nil {
		return false, err
	}
	want, err := b64.DecodeString(parts[5])
	if err != nil || len(want) == 0 || len(want) > 64 {
		return false, errors.New("bad argon2 hash")
	}
	got, err := idKey(ctx, bounded, []byte(pw), salt, t, m, p, uint32(len(want))) // #nosec G115 -- len(want) <= 64
	if err != nil {
		return false, err
	}
	return subtle.ConstantTimeCompare(got, want) == 1, nil
}

// dummyHash is verified against when a username does not exist, so the
// time of a failed sign-in does not tell whether the user exists.
var dummyHash, _ = HashPassword("watchzit-no-such-user")

// BurnTime spends the time of one password verification; like
// VerifyPasswordContext it waits for a hash slot only briefly (ErrBusy).
func BurnTime(ctx context.Context, pw string) error {
	_, err := VerifyPasswordContext(ctx, dummyHash, pw)
	return err
}

// RandomToken returns n random bytes, URL-safe base64 encoded.
func RandomToken(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

// HashToken is the stored form of a bearer token (session, enrollment):
// tokens have 256 bits of entropy, so a plain SHA-256 is enough.
func HashToken(purpose, token string) string {
	h := sha256.Sum256([]byte("watchzit:" + purpose + ":" + token))
	return hex.EncodeToString(h[:])
}
