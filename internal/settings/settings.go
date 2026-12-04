// Package settings stores settings entered in the setup wizard and Settings page.
// Environment variables always win, so operators can pin values in .env or Docker.
package settings

import (
	"context"
	"fmt"
	"strings"

	"vulnradar/internal/config"
)

// KV is the persistence settings need. Implemented by store.Store.
type KV interface {
	GetKV(ctx context.Context, key string) (string, error)
	SetKV(ctx context.Context, key, value string) error
	KVWithPrefix(ctx context.Context, prefix string) (map[string]string, error)
}

// Settings merges environment variables with saved settings.
type Settings struct {
	kv  KV
	env config.Getenv
}

// New creates Settings. env is usually os.Getenv.
func New(kv KV, env config.Getenv) *Settings {
	return &Settings{kv: kv, env: env}
}

// Getter returns a lookup over a snapshot: environment first, then saved settings.
func (s *Settings) Getter(ctx context.Context) (config.Getenv, error) {
	saved, err := s.kv.KVWithPrefix(ctx, config.SettingKeyPrefix)
	if err != nil {
		return nil, fmt.Errorf("load saved settings: %w", err)
	}
	return func(key string) string {
		if v := s.env(key); v != "" {
			return v
		}
		return saved[config.SettingKeyPrefix+key]
	}, nil
}

// FromEnv reports whether key is set in the environment (and so cannot be changed in the app).
func (s *Settings) FromEnv(key string) bool { return s.env(key) != "" }

// Save stores values (keyed by environment variable name). An empty value clears the setting.
// Keys pinned by the environment are rejected so the UI never silently loses an edit.
func (s *Settings) Save(ctx context.Context, values map[string]string) error {
	var pinned []string
	for key := range values {
		if s.FromEnv(key) {
			pinned = append(pinned, key)
		}
	}
	if len(pinned) > 0 {
		return fmt.Errorf("%s set in .env; change it there and restart", strings.Join(pinned, ", "))
	}
	for key, value := range values {
		if err := s.kv.SetKV(ctx, config.SettingKeyPrefix+key, strings.TrimSpace(value)); err != nil {
			return err
		}
	}
	return nil
}
