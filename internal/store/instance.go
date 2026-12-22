package store

import (
	"context"
	"crypto/rand"
	"encoding/hex"
)

// settingInstanceID names this installation for systems that use the API.
const settingInstanceID = "instance_id"

// InstanceID is the random identity (a UUID) of this installation: made at
// the first call, kept in the settings, so updates and a restored console
// backup keep it. Two first calls at once get the same one.
func (s *Store) InstanceID(ctx context.Context) (string, error) {
	var id string
	if err := s.GetSetting(ctx, settingInstanceID, &id); err != nil || id != "" {
		return id, err
	}
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	b[6], b[8] = b[6]&0x0f|0x40, b[8]&0x3f|0x80 // UUID version 4
	h := hex.EncodeToString(b[:])
	id = h[:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:]
	if _, err := s.db.Exec(ctx, `INSERT INTO settings(key, value) VALUES($1, to_jsonb($2::text)) ON CONFLICT (key) DO NOTHING`, settingInstanceID, id); err != nil {
		return "", err
	}
	err := s.GetSetting(ctx, settingInstanceID, &id) // the one that was first
	return id, err
}
