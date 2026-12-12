package config

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestSeedDefaultPinOnlyWhenNoPinIsSet(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "config.json"))
	if err != nil {
		t.Fatal(err)
	}
	if s.PinSet() {
		t.Fatal("a PIN is set on a fresh store")
	}
	if err := s.SeedDefaultPin(); err != nil {
		t.Fatal(err)
	}
	if !s.CheckPin(DefaultPin) {
		t.Fatal("the default PIN was not stored")
	}
	// the user changes it; seeding again must not bring the default back
	pin := "913572"
	if err := s.Update(nil, &pin); err != nil {
		t.Fatal(err)
	}
	if err := s.SeedDefaultPin(); err != nil {
		t.Fatal(err)
	}
	if s.CheckPin(DefaultPin) || !s.CheckPin(pin) {
		t.Fatal("seeding overwrote the user's PIN")
	}
}

func TestAdminPasswordSetOnlyOnce(t *testing.T) {
	s, _ := Open(filepath.Join(t.TempDir(), "config.json"))
	if err := s.SetAdminPassword("short", true); err != ErrBadAdminPassword {
		t.Fatalf("got %v, want ErrBadAdminPassword", err)
	}
	if err := s.SetAdminPassword("a long enough password", true); err != nil {
		t.Fatal(err)
	}
	if err := s.SetAdminPassword("another long password", true); err != ErrAdminPasswordSet {
		t.Fatalf("got %v, want ErrAdminPasswordSet", err)
	}
}

// A user who forgot the admin password empties "adminHash" in config.json by
// hand; the next read must see no password, so the first-run setup returns.
func TestEmptyingAdminHashInTheFileResetsThePassword(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	s, _ := Open(path)
	if err := s.SetAdminPassword("a long enough password", true); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(path)
	var raw map[string]any
	json.Unmarshal(b, &raw)
	raw["adminHash"] = ""
	edited, _ := json.MarshalIndent(raw, "", "  ")
	if err := os.WriteFile(path, edited, 0o600); err != nil {
		t.Fatal(err)
	}
	if s.AdminHash() != "" {
		t.Fatal("the emptied hash was not picked up")
	}
	if err := s.SetAdminPassword("a new long password", true); err != nil {
		t.Fatalf("setting a new password after the reset: %v", err)
	}
}

func TestEmptyingPinHashRestoresDefaultPin(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	s, _ := Open(path)
	pin := "913572"
	s.Update(nil, &pin)
	b, _ := os.ReadFile(path)
	var raw map[string]any
	json.Unmarshal(b, &raw)
	raw["pinHash"] = ""
	edited, _ := json.MarshalIndent(raw, "", "  ")
	os.WriteFile(path, edited, 0o600)
	if err := s.SeedDefaultPin(); err != nil { // what the receiver does on start
		t.Fatal(err)
	}
	if !s.CheckPin(DefaultPin) {
		t.Fatal("the default PIN was not restored")
	}
}
