package admin

import (
	"bytes"
	"encoding/json"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"golang.org/x/crypto/bcrypt"

	"github.com/LucienC/localsend-pi/internal/config"
	"github.com/LucienC/localsend-pi/internal/txlog"
)

func init() { failDelay = 0 }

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

// ---- first-run setup, password change, proxies ----

func newUIFixture(t *testing.T, envHash string, proxies ...string) *fixture {
	t.Helper()
	data, recv := t.TempDir(), t.TempDir()
	set, _ := config.Open(filepath.Join(data, "config.json"))
	lg, _ := txlog.Open(filepath.Join(data, "t.jsonl"), 100)
	var nets []*net.IPNet
	for _, p := range proxies {
		_, n, _ := net.ParseCIDR(p)
		nets = append(nets, n)
	}
	s := New(Options{PasswordHash: envHash, ReceiveDir: recv, MaxFileBytes: 1 << 30, MinFreeBytes: 1 << 20, Settings: set, Log: lg, TrustedProxies: nets})
	ts := httptest.NewServer(s.Handler())
	t.Cleanup(ts.Close)
	jar, _ := cookiejar.New(nil)
	return &fixture{t: t, ts: ts, client: &http.Client{Jar: jar}, recv: recv, set: set}
}

func (f *fixture) state() string {
	f.t.Helper()
	resp, err := f.client.Get(f.ts.URL + "/api/session")
	if err != nil {
		f.t.Fatal(err)
	}
	defer resp.Body.Close()
	var out struct{ State string }
	json.NewDecoder(resp.Body).Decode(&out)
	return out.State
}

func TestFirstRunSetupThenLogin(t *testing.T) {
	f := newUIFixture(t, "")
	if f.state() != "setup" {
		t.Fatalf("state %q, want setup", f.state())
	}
	if r := f.do("POST", "/api/setup", map[string]string{"password": "short"}, nil); r.StatusCode != 400 {
		t.Fatalf("short password: %d, want 400", r.StatusCode)
	}
	if r := f.do("POST", "/api/setup", map[string]string{"password": "a good long password"}, nil); r.StatusCode != 200 {
		t.Fatalf("setup: %d", r.StatusCode)
	}
	if f.state() != "ok" {
		t.Fatalf("state after setup %q, want ok (logged in)", f.state())
	}
	// setup can only happen once
	if r := f.do("POST", "/api/setup", map[string]string{"password": "another long password"}, nil); r.StatusCode != 409 {
		t.Fatalf("second setup: %d, want 409", r.StatusCode)
	}
	// a fresh browser must log in with the chosen password
	g := newUIFixtureSharing(t, f)
	if g.state() != "login" {
		t.Fatalf("state %q, want login", g.state())
	}
	if r := g.do("POST", "/api/login", map[string]string{"password": "a good long password"}, nil); r.StatusCode != 200 {
		t.Fatalf("login with the setup password: %d", r.StatusCode)
	}
}

// newUIFixtureSharing returns a new browser (empty cookie jar) on the same server.
func newUIFixtureSharing(t *testing.T, f *fixture) *fixture {
	jar, _ := cookiejar.New(nil)
	return &fixture{t: t, ts: f.ts, client: &http.Client{Jar: jar}, recv: f.recv, set: f.set}
}

func TestEnvHashDisablesSetupAndPasswordChange(t *testing.T) {
	hash, _ := bcrypt.GenerateFromPassword([]byte("env password 123"), bcrypt.MinCost)
	f := newUIFixture(t, string(hash))
	if f.state() != "login" {
		t.Fatalf("state %q, want login", f.state())
	}
	if r := f.do("POST", "/api/setup", map[string]string{"password": "a good long password"}, nil); r.StatusCode != 409 {
		t.Fatalf("setup with env hash: %d, want 409", r.StatusCode)
	}
	if r := f.do("POST", "/api/login", map[string]string{"password": "env password 123"}, nil); r.StatusCode != 200 {
		t.Fatalf("login: %d", r.StatusCode)
	}
	if r := f.do("POST", "/api/password", map[string]string{"current": "env password 123", "new": "something else long"}, nil); r.StatusCode != 409 {
		t.Fatalf("password change with env hash: %d, want 409", r.StatusCode)
	}
}

func TestChangePasswordNeedsCurrentPassword(t *testing.T) {
	f := newUIFixture(t, "")
	f.do("POST", "/api/setup", map[string]string{"password": "first long password"}, nil)
	if r := f.do("POST", "/api/password", map[string]string{"current": "wrong wrong wrong", "new": "second long password"}, nil); r.StatusCode != 401 {
		t.Fatalf("wrong current: %d, want 401", r.StatusCode)
	}
	if r := f.do("POST", "/api/password", map[string]string{"current": "first long password", "new": "second long password"}, nil); r.StatusCode != 200 {
		t.Fatalf("change: %d", r.StatusCode)
	}
	g := newUIFixtureSharing(t, f)
	if r := g.do("POST", "/api/login", map[string]string{"password": "first long password"}, nil); r.StatusCode == 200 {
		t.Fatal("old password still works")
	}
	if r := g.do("POST", "/api/login", map[string]string{"password": "second long password"}, nil); r.StatusCode != 200 {
		t.Fatalf("new password: %d", r.StatusCode)
	}
}

func TestForwardedHeadersAreIgnoredWithoutTrustedProxy(t *testing.T) {
	f := newUIFixture(t, "")
	f.do("POST", "/api/setup", map[string]string{"password": "first long password"}, nil)
	g := newUIFixtureSharing(t, f)
	// An attacker rotating X-Forwarded-For must not dodge the lockout.
	for i := 0; i < loginMaxFail; i++ {
		g.do("POST", "/api/login", map[string]string{"password": "nope"}, map[string]string{"X-Forwarded-For": "10.9.9." + string(rune('1'+i))})
	}
	r := g.do("POST", "/api/login", map[string]string{"password": "first long password"}, map[string]string{"X-Forwarded-For": "10.1.1.1"})
	if r.StatusCode != 429 {
		t.Fatalf("got %d, want 429: the spoofed header bypassed the lockout", r.StatusCode)
	}
}

func TestForwardedHeadersAreUsedFromTrustedProxy(t *testing.T) {
	f := newUIFixture(t, "", "127.0.0.0/8") // the test client connects from loopback
	f.do("POST", "/api/setup", map[string]string{"password": "first long password"}, nil)
	g := newUIFixtureSharing(t, f)
	for i := 0; i < loginMaxFail; i++ {
		g.do("POST", "/api/login", map[string]string{"password": "nope"}, map[string]string{"X-Forwarded-For": "10.0.0.5"})
	}
	if r := g.do("POST", "/api/login", map[string]string{"password": "first long password"}, map[string]string{"X-Forwarded-For": "10.0.0.5"}); r.StatusCode != 429 {
		t.Fatalf("locked client: %d, want 429", r.StatusCode)
	}
	// a different client behind the same proxy is not locked out
	if r := g.do("POST", "/api/login", map[string]string{"password": "first long password"}, map[string]string{"X-Forwarded-For": "10.0.0.6"}); r.StatusCode != 200 {
		t.Fatalf("other client: %d, want 200", r.StatusCode)
	}
}

func TestGlobalLoginCap(t *testing.T) {
	f := newUIFixture(t, "")
	f.do("POST", "/api/setup", map[string]string{"password": "first long password"}, nil)
	f2 := newUIFixture(t, "", "127.0.0.0/8")
	f2.do("POST", "/api/setup", map[string]string{"password": "first long password"}, nil)
	g := newUIFixtureSharing(t, f2)
	for i := 0; i < globalMax; i++ { // 30 wrong tries from 30 different clients
		g.do("POST", "/api/login", map[string]string{"password": "nope"}, map[string]string{"X-Forwarded-For": "10.2.0." + itoa(i)})
	}
	if r := g.do("POST", "/api/login", map[string]string{"password": "first long password"}, map[string]string{"X-Forwarded-For": "10.3.0.1"}); r.StatusCode != 429 {
		t.Fatalf("got %d, want 429 once the global cap is hit", r.StatusCode)
	}
}

func itoa(n int) string { return strconv.Itoa(n) }
