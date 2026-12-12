// Package store handles the folder where received files live: safe names,
// collision-free commits, listing, deletion and disk usage.
package store

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"
	"unicode"
)

const maxNameBytes = 200

// IncomingDir is the hidden folder (inside the receive folder) that holds
// partial uploads. It never shows up in listings.
const IncomingDir = ".incoming"

var ErrBadName = errors.New("invalid file name")

// SanitizeName turns a sender-supplied file name into a safe single path
// component. Directory parts are dropped, control characters removed and
// leading dots replaced so a file can never be hidden or escape the folder.
func SanitizeName(raw string) (string, error) {
	s := strings.ReplaceAll(raw, "\\", "/")
	s = path.Base(s)
	s = strings.Map(func(r rune) rune {
		if r == 0 || unicode.IsControl(r) {
			return -1
		}
		return r
	}, s)
	s = strings.TrimSpace(s)
	if s == "" || s == "." || s == ".." || s == "/" {
		return "", ErrBadName
	}
	s = strings.TrimLeft(s, ".")
	if s == "" {
		return "", ErrBadName
	}
	if len(s) > maxNameBytes {
		ext := path.Ext(s)
		if len(ext) > 20 {
			ext = ""
		}
		base := s[:len(s)-len(ext)]
		for len(base)+len(ext) > maxNameBytes {
			r := []rune(base)
			base = string(r[:len(r)-1])
		}
		s = base + ext
	}
	return s, nil
}

// Commit moves the finished temporary file into dir under name, adding
// " (1)", " (2)"... before the extension if the name is taken. It never
// overwrites an existing file. The temporary file is removed.
func Commit(tmp, dir, name string) (string, error) {
	ext := path.Ext(name)
	stem := strings.TrimSuffix(name, ext)
	for i := 0; i < 10000; i++ {
		candidate := name
		if i > 0 {
			candidate = fmt.Sprintf("%s (%d)%s", stem, i, ext)
		}
		err := os.Link(tmp, filepath.Join(dir, candidate))
		if err == nil {
			_ = os.Remove(tmp)
			return candidate, nil
		}
		if !errors.Is(err, fs.ErrExist) {
			return "", err
		}
	}
	return "", errors.New("could not find a free file name")
}

// File describes one received file.
type File struct {
	Name    string    `json:"name"`
	Size    int64     `json:"size"`
	ModTime time.Time `json:"modTime"`
}

// List returns the regular, non-hidden files of dir, newest first.
func List(dir string) ([]File, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	files := make([]File, 0, len(entries))
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".") || !e.Type().IsRegular() {
			continue
		}
		info, err := e.Info()
		if err != nil {
			continue
		}
		files = append(files, File{Name: e.Name(), Size: info.Size(), ModTime: info.ModTime()})
	}
	sort.Slice(files, func(i, j int) bool { return files[i].ModTime.After(files[j].ModTime) })
	return files, nil
}

// Resolve validates a name received from the admin API and returns the full
// path of a regular, non-hidden file directly inside dir.
func Resolve(dir, name string) (string, error) {
	if name == "" || name != filepath.Base(name) || strings.HasPrefix(name, ".") ||
		strings.ContainsRune(name, 0) || strings.ContainsAny(name, "/\\") {
		return "", ErrBadName
	}
	p := filepath.Join(dir, name)
	info, err := os.Lstat(p)
	if err != nil {
		return "", err
	}
	if !info.Mode().IsRegular() {
		return "", ErrBadName
	}
	return p, nil
}

// Disk describes the space used by received files and the free space on the
// volume that holds them.
type Disk struct {
	TotalBytes int64 `json:"totalBytes"`
	FreeBytes  int64 `json:"freeBytes"`
	UsedByApp  int64 `json:"usedByFiles"`
	FileCount  int   `json:"fileCount"`
}

// Free returns the free bytes available to unprivileged users on dir's volume.
func Free(dir string) (int64, error) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(dir, &st); err != nil {
		return 0, err
	}
	return int64(st.Bavail) * int64(st.Bsize), nil
}

// Usage reports disk usage for dir.
func Usage(dir string) (Disk, error) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(dir, &st); err != nil {
		return Disk{}, err
	}
	d := Disk{
		TotalBytes: int64(st.Blocks) * int64(st.Bsize),
		FreeBytes:  int64(st.Bavail) * int64(st.Bsize),
	}
	files, err := List(dir)
	if err != nil {
		return d, err
	}
	for _, f := range files {
		d.UsedByApp += f.Size
	}
	d.FileCount = len(files)
	return d, nil
}
