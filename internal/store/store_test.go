package store

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSanitizeName(t *testing.T) {
	cases := map[string]string{
		"photo.jpg":        "photo.jpg",
		"../../etc/passwd": "passwd",
		"..\\..\\win.ini":  "win.ini",
		"/abs/x.txt":       "x.txt",
		".bashrc":          "bashrc",
		"...dots.txt":      "dots.txt",
		"a\x00b.txt":       "ab.txt",
		"  spaced.txt  ":   "spaced.txt",
		"dir/sub/file.pdf": "file.pdf",
		"émoji 📷.heic":     "émoji 📷.heic",
	}
	for in, want := range cases {
		got, err := SanitizeName(in)
		if err != nil || got != want {
			t.Errorf("SanitizeName(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	for _, bad := range []string{"", ".", "..", "/", "...", "\x00"} {
		if got, err := SanitizeName(bad); err == nil {
			t.Errorf("SanitizeName(%q) = %q, want an error", bad, got)
		}
	}
}

func TestSanitizeNameLongNameKeepsExtension(t *testing.T) {
	got, err := SanitizeName(strings.Repeat("a", 500) + ".mp4")
	if err != nil || len(got) > maxNameBytes || !strings.HasSuffix(got, ".mp4") {
		t.Fatalf("got %d bytes %q, %v", len(got), got[len(got)-10:], err)
	}
}

func TestCommitNeverOverwrites(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "a.txt"), []byte("old"), 0o644)
	tmp := filepath.Join(dir, ".t")
	os.WriteFile(tmp, []byte("new"), 0o644)
	name, err := Commit(tmp, dir, "a.txt")
	if err != nil || name != "a (1).txt" {
		t.Fatalf("got %q, %v", name, err)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "a.txt")); string(b) != "old" {
		t.Fatal("existing file was overwritten")
	}
	if _, err := os.Stat(tmp); err == nil {
		t.Fatal("temporary file was not removed")
	}
}

func TestResolveRefusesUnsafeNames(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "ok.txt"), nil, 0o644)
	os.WriteFile(filepath.Join(dir, ".hidden"), nil, 0o644)
	os.Mkdir(filepath.Join(dir, "sub"), 0o755)
	os.Symlink("/etc/passwd", filepath.Join(dir, "link"))
	if _, err := Resolve(dir, "ok.txt"); err != nil {
		t.Fatalf("ok.txt: %v", err)
	}
	for _, bad := range []string{"", "../x", "a/b", ".hidden", "sub", "link", "..", "a\\b"} {
		if _, err := Resolve(dir, bad); err == nil {
			t.Errorf("Resolve(%q) succeeded, want an error", bad)
		}
	}
}

func TestListSkipsHiddenAndDirs(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "a.txt"), []byte("x"), 0o644)
	os.WriteFile(filepath.Join(dir, ".hidden"), nil, 0o644)
	os.Mkdir(filepath.Join(dir, IncomingDir), 0o755)
	files, err := List(dir)
	if err != nil || len(files) != 1 || files[0].Name != "a.txt" {
		t.Fatalf("got %+v, %v", files, err)
	}
}

func FuzzSanitizeName(f *testing.F) {
	for _, seed := range []string{"a.txt", "../x", "..\\y", "/etc/passwd", ".hidden", "a\x00b", strings.Repeat("é", 300)} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, in string) {
		out, err := SanitizeName(in)
		if err != nil {
			return
		}
		if out == "" || strings.ContainsAny(out, "/\\\x00") || strings.HasPrefix(out, ".") || len(out) > maxNameBytes {
			t.Fatalf("SanitizeName(%q) = %q is unsafe", in, out)
		}
	})
}
