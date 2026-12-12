package admin

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/crypto/bcrypt"

	"github.com/LucienC/localsend-pi/internal/config"
	"github.com/LucienC/localsend-pi/internal/txlog"
)

type fixture struct {
	t      *testing.T
	ts     *httptest.Server
	client *http.Client
	recv   string
	set    *config.Store
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	data, recv := t.TempDir(), t.TempDir()
	set, _ := config.Open(filepath.Join(data, "config.json"))
	lg, _ := txlog.Open(filepath.Join(data, "t.jsonl"), 100)
	hash, _ := bcrypt.GenerateFromPassword([]byte("correct horse battery"), bcrypt.MinCost)
	s := New(Options{PasswordHash: string(hash), ReceiveDir: recv, MaxFileBytes: 1 << 30, MinFreeBytes: 1 << 20, Settings: set, Log: lg})
	ts := httptest.NewServer(s.Handler())
	t.Cleanup(ts.Close)
	jar, _ := cookiejar.New(nil)
	return &fixture{t: t, ts: ts, client: &http.Client{Jar: jar}, recv: recv, set: set}
}

func (f *fixture) do(method, path string, body any, headers map[string]string) *http.Response {
	f.t.Helper()
	var rd *bytes.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	} else {
		rd = bytes.NewReader(nil)
	}
	req, _ := http.NewRequest(method, f.ts.URL+path, rd)
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := f.client.Do(req)
	if err != nil {
		f.t.Fatal(err)
	}
	resp.Body.Close()
	return resp
}

func (f *fixture) login() {
	f.t.Helper()
	if r := f.do("POST", "/api/login", map[string]string{"password": "correct horse battery"}, nil); r.StatusCode != 200 {
		f.t.Fatalf("login: %d", r.StatusCode)
	}
}

func TestEverythingNeedsLogin(t *testing.T) {
	f := newFixture(t)
	for _, c := range [][2]string{
		{"GET", "/api/status"}, {"GET", "/api/transfers"}, {"GET", "/api/files"},
		{"GET", "/api/files/download?name=a"}, {"DELETE", "/api/files?name=a"}, {"PUT", "/api/settings"},
	} {
		if r := f.do(c[0], c[1], nil, nil); r.StatusCode != 401 {
			t.Errorf("%s %s without login: got %d, want 401", c[0], c[1], r.StatusCode)
		}
	}
}

func TestWrongPasswordIsRefusedAndLocksOut(t *testing.T) {
	f := newFixture(t)
	for i := 0; i < loginMaxFail; i++ {
		if r := f.do("POST", "/api/login", map[string]string{"password": "nope"}, nil); r.StatusCode != 401 {
			t.Fatalf("attempt %d: %d", i, r.StatusCode)
		}
	}
	// locked out: even the right password is refused
	if r := f.do("POST", "/api/login", map[string]string{"password": "correct horse battery"}, nil); r.StatusCode != 429 {
		t.Fatalf("got %d, want 429", r.StatusCode)
	}
}

func TestLoginThenStatusThenLogout(t *testing.T) {
	f := newFixture(t)
	f.login()
	if r := f.do("GET", "/api/status", nil, nil); r.StatusCode != 200 {
		t.Fatalf("status: %d", r.StatusCode)
	}
	f.do("POST", "/api/logout", nil, nil)
	if r := f.do("GET", "/api/status", nil, nil); r.StatusCode != 401 {
		t.Fatalf("after logout: %d", r.StatusCode)
	}
}

func TestDeleteAndDownloadRefuseTraversal(t *testing.T) {
	f := newFixture(t)
	f.login()
	secret := filepath.Join(filepath.Dir(f.recv), "secret.txt")
	os.WriteFile(secret, []byte("s"), 0o600)
	for _, name := range []string{"../secret.txt", "..%2Fsecret.txt", "/etc/passwd", ".hidden"} {
		if r := f.do("DELETE", "/api/files?name="+name, nil, nil); r.StatusCode == 200 {
			t.Errorf("delete %q succeeded", name)
		}
		if r := f.do("GET", "/api/files/download?name="+name, nil, nil); r.StatusCode == 200 {
			t.Errorf("download %q succeeded", name)
		}
	}
	if _, err := os.Stat(secret); err != nil {
		t.Fatal("file outside the receive folder was touched")
	}
}

func TestDeleteReceivedFile(t *testing.T) {
	f := newFixture(t)
	f.login()
	p := filepath.Join(f.recv, "a.txt")
	os.WriteFile(p, []byte("x"), 0o644)
	if r := f.do("DELETE", "/api/files?name=a.txt", nil, nil); r.StatusCode != 200 {
		t.Fatalf("got %d", r.StatusCode)
	}
	if _, err := os.Stat(p); err == nil {
		t.Fatal("file still exists")
	}
}

func TestSettingsChangeAliasAndPin(t *testing.T) {
	f := newFixture(t)
	f.login()
	if r := f.do("PUT", "/api/settings", map[string]string{"alias": "Raspberry", "pin": "246810"}, nil); r.StatusCode != 200 {
		t.Fatalf("got %d", r.StatusCode)
	}
	if f.set.Get().Alias != "Raspberry" || !f.set.CheckPin("246810") || f.set.CheckPin("1234") {
		t.Fatal("settings not applied")
	}
	if r := f.do("PUT", "/api/settings", map[string]string{"pin": "12"}, nil); r.StatusCode != 400 {
		t.Fatalf("short PIN: got %d, want 400", r.StatusCode)
	}
}

func TestCrossOriginWritesAreRefused(t *testing.T) {
	f := newFixture(t)
	f.login()
	r := f.do("PUT", "/api/settings", map[string]string{"alias": "x"}, map[string]string{"Origin": "https://evil.example"})
	if r.StatusCode != 403 {
		t.Fatalf("got %d, want 403", r.StatusCode)
	}
}
