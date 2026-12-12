// Package config holds the settings shared by the receiver and the admin UI.
// They live in one small JSON file in the data volume; each process re-reads
// it when it changes, so a change made in the admin applies right away.
package config

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
	"unicode"

	"golang.org/x/crypto/bcrypt"
)

const DefaultAlias = "Pi"

type Settings struct {
	Alias   string `json:"alias"`
	PinHash string `json:"pinHash"`
}

type Store struct {
	path string

	mu      sync.Mutex
	cur     Settings
	modTime time.Time
	size    int64
}

func Open(path string) (*Store, error) {
	s := &Store{path: path}
	if err := s.reload(); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *Store) reload() error {
	info, err := os.Stat(s.path)
	if errors.Is(err, os.ErrNotExist) {
		s.cur = Settings{Alias: DefaultAlias}
		s.modTime, s.size = time.Time{}, 0
		return nil
	}
	if err != nil {
		return err
	}
	if info.ModTime().Equal(s.modTime) && info.Size() == s.size {
		return nil
	}
	b, err := os.ReadFile(s.path)
	if err != nil {
		return err
	}
	var cur Settings
	if err := json.Unmarshal(b, &cur); err != nil {
		return err
	}
	if cur.Alias == "" {
		cur.Alias = DefaultAlias
	}
	s.cur, s.modTime, s.size = cur, info.ModTime(), info.Size()
	return nil
}

// Get returns the current settings, picking up changes made by the other process.
func (s *Store) Get() Settings {
	s.mu.Lock()
	defer s.mu.Unlock()
	_ = s.reload() // on a read error keep the last good settings
	return s.cur
}

func (s *Store) save(cur Settings) error {
	b, err := json.MarshalIndent(cur, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(s.path), ".config-*.tmp")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(b); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp.Name(), s.path); err != nil {
		return err
	}
	s.cur = cur
	s.modTime, s.size = time.Time{}, 0 // force a re-read of the stored file
	return nil
}

var ErrBadAlias = errors.New("alias must be 1 to 32 printable characters")
var ErrBadPin = errors.New("PIN must be 4 to 32 characters")

// Update changes the alias and/or the PIN (nil leaves a value unchanged).
func (s *Store) Update(alias, pin *string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	_ = s.reload()
	cur := s.cur
	if alias != nil {
		a := strings.TrimSpace(*alias)
		if a == "" || len([]rune(a)) > 32 || strings.IndexFunc(a, unicode.IsControl) >= 0 {
			return ErrBadAlias
		}
		cur.Alias = a
	}
	if pin != nil {
		if len(*pin) < 4 || len(*pin) > 32 {
			return ErrBadPin
		}
		h, err := bcrypt.GenerateFromPassword([]byte(*pin), bcrypt.DefaultCost)
		if err != nil {
			return err
		}
		cur.PinHash = string(h)
	}
	return s.save(cur)
}

// SeedPin stores an initial PIN if none is set yet.
func (s *Store) SeedPin(pin string) error {
	if pin == "" || s.Get().PinHash != "" {
		return nil
	}
	return s.Update(nil, &pin)
}

// CheckPin reports whether pin matches the stored PIN. With no PIN set it is
// always false: the receiver refuses transfers until one is configured.
func (s *Store) CheckPin(pin string) bool {
	h := s.Get().PinHash
	if h == "" || pin == "" {
		return false
	}
	return bcrypt.CompareHashAndPassword([]byte(h), []byte(pin)) == nil
}

func (s *Store) PinSet() bool { return s.Get().PinHash != "" }
