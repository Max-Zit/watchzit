package store

import (
	"bytes"
	"context"
	"os"
	"testing"

	"github.com/max-zit/watchzit/internal/testdb"
)

func TestMain(m *testing.M) { os.Exit(testdb.Main(m)) }

// TestFactorsMoveOver: the authenticator an account has before the update
// works after it, with its replay guard; an account that says it has one
// but has no secret sets it up again.
func TestFactorsMoveOver(t *testing.T) {
	ctx := context.Background()
	s, err := Connect(ctx, testdb.URL(t))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err := s.UseSecretKey(bytes.Repeat([]byte{3}, 32)); err != nil {
		t.Fatal(err)
	}
	tx, err := s.db.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	if err := migrateTx(ctx, tx, 59); err != nil {
		t.Fatal(err)
	}
	const secret, step = "JBSWY3DPEHPK3PXP", int64(59000000)
	for _, u := range []struct {
		name, secret string
		on           bool
	}{{"ana", secret, true}, {"broken", "", true}, {"fresh", "PENDING", false}} {
		sealed := ""
		if u.secret != "" {
			sealed = s.box.seal("users.totp_secret", u.secret)
		}
		if _, err := tx.Exec(ctx, `INSERT INTO users(username, password_hash, role, totp_enabled, totp_secret, totp_last_step, recovery_codes) VALUES($1,'x','admin',$2,$3,$4,'{a,b}')`,
			u.name, u.on, sealed, step); err != nil {
			t.Fatal(err)
		}
	}
	if err := migrateTx(ctx, tx, 0); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	users, err := s.Users(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, u := range users {
		tf, err := s.GetTwoFactor(ctx, u.ID)
		if err != nil {
			t.Fatal(err)
		}
		if u.Username != "ana" {
			if tf.Enabled || len(tf.Apps) != 0 {
				t.Fatalf("%s: %+v", u.Username, tf)
			}
			continue
		}
		if !tf.Enabled || tf.Codes != 2 || len(tf.Apps) != 1 || tf.Apps[0].Secret != secret || tf.Apps[0].LastStep != step || tf.Apps[0].CreatedAt != nil {
			t.Fatalf("moved: %+v", tf)
		}
		if ok, _ := s.UseTOTPStep(ctx, u.ID, tf.Apps[0].ID, step); ok {
			t.Fatal("a code from before the update works again")
		}
	}
}
