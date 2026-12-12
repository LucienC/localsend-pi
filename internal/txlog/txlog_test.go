package txlog

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

func TestAppendReadNewestFirstAndTrim(t *testing.T) {
	path := filepath.Join(t.TempDir(), "t.jsonl")
	l, err := Open(path, 10)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 30; i++ {
		if err := l.Append(Entry{File: fmt.Sprint(i), Result: "ok"}); err != nil {
			t.Fatal(err)
		}
	}
	all, err := l.Read(0)
	if err != nil {
		t.Fatal(err)
	}
	if len(all) > 12 || len(all) < 10 {
		t.Fatalf("log not capped: %d entries", len(all))
	}
	if all[0].File != "29" {
		t.Fatalf("newest entry first: got %q", all[0].File)
	}
	if got, _ := l.Read(3); len(got) != 3 {
		t.Fatalf("limit ignored: %d", len(got))
	}
	if fi, _ := os.Stat(path); fi.Mode().Perm() != 0o600 {
		t.Fatalf("log file mode %v", fi.Mode().Perm())
	}
}

func TestReadMissingFile(t *testing.T) {
	l, err := Open(filepath.Join(t.TempDir(), "none.jsonl"), 10)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := l.Read(0); err != nil || len(got) != 0 {
		t.Fatalf("got %v, %v", got, err)
	}
}
