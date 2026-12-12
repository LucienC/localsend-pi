// Package txlog keeps the transfer history as a JSON-lines file capped at the
// last N entries. The receiver appends; the admin only reads.
package txlog

import (
	"bufio"
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"time"
)

type Entry struct {
	Time   time.Time `json:"time"`
	Sender string    `json:"sender"`
	IP     string    `json:"ip"`
	File   string    `json:"file"`
	Size   int64     `json:"size"`
	Result string    `json:"result"` // ok | rejected | failed
	Detail string    `json:"detail,omitempty"`
}

type Log struct {
	path string
	max  int

	mu    sync.Mutex
	count int
}

func Open(path string, max int) (*Log, error) {
	l := &Log{path: path, max: max}
	entries, err := l.Read(0)
	if err != nil {
		return nil, err
	}
	l.count = len(entries)
	return l, nil
}

// Append adds an entry, trimming the file to the last max entries once it has
// grown 20% past the cap.
func (l *Log) Append(e Entry) error {
	if e.Time.IsZero() {
		e.Time = time.Now().UTC()
	}
	line, err := json.Marshal(e)
	if err != nil {
		return err
	}
	line = append(line, '\n')

	l.mu.Lock()
	defer l.mu.Unlock()
	f, err := os.OpenFile(l.path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	_, werr := f.Write(line)
	cerr := f.Close()
	if werr != nil {
		return werr
	}
	if cerr != nil {
		return cerr
	}
	l.count++
	if l.count > l.max+l.max/5 {
		return l.trim()
	}
	return nil
}

func (l *Log) trim() error {
	entries, err := l.Read(l.max)
	if err != nil {
		return err
	}
	var buf bytes.Buffer
	for i := len(entries) - 1; i >= 0; i-- { // Read returns newest first
		b, _ := json.Marshal(entries[i])
		buf.Write(b)
		buf.WriteByte('\n')
	}
	tmp, err := os.CreateTemp(filepath.Dir(l.path), ".log-*.tmp")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(buf.Bytes()); err != nil {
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
	if err := os.Rename(tmp.Name(), l.path); err != nil {
		return err
	}
	l.count = len(entries)
	return nil
}

// Read returns up to limit entries, newest first (limit 0 means all).
func (l *Log) Read(limit int) ([]Entry, error) {
	f, err := os.Open(l.path)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var all []Entry
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for sc.Scan() {
		var e Entry
		if json.Unmarshal(sc.Bytes(), &e) == nil {
			all = append(all, e)
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	for i, j := 0, len(all)-1; i < j; i, j = i+1, j-1 {
		all[i], all[j] = all[j], all[i]
	}
	if limit > 0 && len(all) > limit {
		all = all[:limit]
	}
	return all, nil
}
