package receiver

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/LucienC/localsend-pi/internal/config"
	"github.com/LucienC/localsend-pi/internal/txlog"
)

type env struct {
	t    *testing.T
	srv  *httptest.Server
	dir  string
	set  *config.Store
	logs *txlog.Log
}

func newEnv(t *testing.T, mutate func(*Options)) *env {
	t.Helper()
	data, recv := t.TempDir(), t.TempDir()
	set, err := config.Open(filepath.Join(data, "config.json"))
	if err != nil {
		t.Fatal(err)
	}
	pin := "1234"
	if err := set.Update(nil, &pin); err != nil {
		t.Fatal(err)
	}
	lg, err := txlog.Open(filepath.Join(data, "t.jsonl"), 100)
	if err != nil {
		t.Fatal(err)
	}
	opt := Options{Port: 53317, DataDir: data, ReceiveDir: recv, MaxFileBytes: 1 << 20, MinFreeBytes: 0, Settings: set, Log: lg}
	if mutate != nil {
		mutate(&opt)
	}
	s := New(opt, "abc123")
	ts := httptest.NewServer(s.Handler())
	t.Cleanup(ts.Close)
	return &env{t: t, srv: ts, dir: recv, set: set, logs: lg}
}

func (e *env) prepare(pin string, files map[string]fileReq) (*http.Response, map[string]any) {
	e.t.Helper()
	body, _ := json.Marshal(prepareReq{Info: DeviceInfo{Alias: "phone", Fingerprint: "ffff"}, Files: files})
	url := e.srv.URL + "/api/localsend/v2/prepare-upload"
	if pin != "" {
		url += "?pin=" + pin
	}
	resp, err := http.Post(url, "application/json", bytes.NewReader(body))
	if err != nil {
		e.t.Fatal(err)
	}
	defer resp.Body.Close()
	var out map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&out)
	return resp, out
}

func (e *env) upload(session, fileID, token string, data []byte) int {
	e.t.Helper()
	url := e.srv.URL + "/api/localsend/v2/upload?sessionId=" + session + "&fileId=" + fileID + "&token=" + token
	resp, err := http.Post(url, "application/octet-stream", bytes.NewReader(data))
	if err != nil {
		e.t.Fatal(err)
	}
	resp.Body.Close()
	return resp.StatusCode
}

func one(name string, size int) map[string]fileReq {
	return map[string]fileReq{"f1": {ID: "f1", FileName: name, Size: int64(size), FileType: "text/plain"}}
}

// ids returns the sessionId and the token of file f1.
func ids(out map[string]any) (string, string) {
	files := out["files"].(map[string]any)
	return out["sessionId"].(string), files["f1"].(string)
}

func TestInfo(t *testing.T) {
	e := newEnv(t, nil)
	resp, err := http.Get(e.srv.URL + "/api/localsend/v2/info")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var info DeviceInfo
	json.NewDecoder(resp.Body).Decode(&info)
	if resp.StatusCode != 200 || info.Alias != "Pi" || info.Fingerprint != "abc123" || info.Version != "2.0" || info.DeviceType != "server" {
		t.Fatalf("unexpected info: %d %+v", resp.StatusCode, info)
	}
}

func TestPinRequiredAndChecked(t *testing.T) {
	e := newEnv(t, nil)
	if resp, _ := e.prepare("", one("a.txt", 3)); resp.StatusCode != 401 {
		t.Fatalf("no pin: got %d", resp.StatusCode)
	}
	if resp, _ := e.prepare("9999", one("a.txt", 3)); resp.StatusCode != 401 {
		t.Fatalf("wrong pin: got %d", resp.StatusCode)
	}
	if resp, out := e.prepare("1234", one("a.txt", 3)); resp.StatusCode != 200 || out["sessionId"] == nil {
		t.Fatalf("good pin: got %d %v", resp.StatusCode, out)
	}
}

func TestNoPinConfiguredRefusesEverything(t *testing.T) {
	e := newEnv(t, func(o *Options) {
		data := t.TempDir()
		set, _ := config.Open(filepath.Join(data, "config.json"))
		o.Settings = set
	})
	if resp, _ := e.prepare("1234", one("a.txt", 3)); resp.StatusCode != 403 {
		t.Fatalf("got %d, want 403", resp.StatusCode)
	}
}

func TestPinLockout(t *testing.T) {
	e := newEnv(t, nil)
	for i := 0; i < pinMaxFails; i++ {
		if resp, _ := e.prepare("0000", one("a.txt", 3)); resp.StatusCode != 401 {
			t.Fatalf("attempt %d: got %d", i, resp.StatusCode)
		}
	}
	// even the right PIN is refused while locked out
	if resp, _ := e.prepare("1234", one("a.txt", 3)); resp.StatusCode != 429 {
		t.Fatalf("got %d, want 429", resp.StatusCode)
	}
}

func TestUploadHappyPathAndDuplicateNames(t *testing.T) {
	e := newEnv(t, nil)
	for i, want := range []string{"note.txt", "note (1).txt"} {
		_, out := e.prepare("1234", one("note.txt", 5))
		sid, tok := ids(out)
		if code := e.upload(sid, "f1", tok, []byte("hello")); code != 200 {
			t.Fatalf("upload %d: got %d", i, code)
		}
		b, err := os.ReadFile(filepath.Join(e.dir, want))
		if err != nil || string(b) != "hello" {
			t.Fatalf("expected %q with content hello: %v %q", want, err, b)
		}
	}
	entries, _ := e.logs.Read(0)
	if len(entries) != 2 || entries[0].Result != "ok" {
		t.Fatalf("unexpected log: %+v", entries)
	}
}

func TestUploadRejectsBadToken(t *testing.T) {
	e := newEnv(t, nil)
	_, out := e.prepare("1234", one("a.txt", 3))
	sid, _ := ids(out)
	if code := e.upload(sid, "f1", "wrong", []byte("abc")); code != 403 {
		t.Fatalf("got %d, want 403", code)
	}
	if code := e.upload("nope", "f1", "wrong", []byte("abc")); code != 403 {
		t.Fatalf("got %d, want 403", code)
	}
}

func TestUploadWrongSizeIsRejectedAndLeavesNothing(t *testing.T) {
	e := newEnv(t, nil)
	for _, body := range []string{"ab", "abcd"} { // shorter and longer than declared 3
		_, out := e.prepare("1234", one("a.txt", 3))
		sid, tok := ids(out)
		if code := e.upload(sid, "f1", tok, []byte(body)); code == 200 {
			t.Fatalf("body %q accepted", body)
		}
		// free the session for the next round
		http.Post(e.srv.URL+"/api/localsend/v2/cancel?sessionId="+sid, "", nil)
	}
	if _, err := os.Stat(filepath.Join(e.dir, "a.txt")); err == nil {
		t.Fatal("a file was committed despite a wrong size")
	}
}

func TestPathTraversalNamesStayInsideFolder(t *testing.T) {
	e := newEnv(t, nil)
	for _, name := range []string{"../../etc/passwd", "..\\..\\boot.ini", "/abs/path/x.txt", ".hidden"} {
		_, out := e.prepare("1234", one(name, 1))
		sid, tok := ids(out)
		if code := e.upload(sid, "f1", tok, []byte("x")); code != 200 {
			t.Fatalf("%q: got %d", name, code)
		}
	}
	for _, want := range []string{"passwd", "boot.ini", "x.txt", "hidden"} {
		if _, err := os.Stat(filepath.Join(e.dir, want)); err != nil {
			t.Errorf("expected %s in the receive folder: %v", want, err)
		}
	}
	parent := filepath.Dir(e.dir)
	if _, err := os.Stat(filepath.Join(parent, "etc")); err == nil {
		t.Fatal("a file escaped to the parent folder")
	}
}

func TestFileTooLarge(t *testing.T) {
	e := newEnv(t, nil)
	if resp, _ := e.prepare("1234", one("big.bin", 2<<20)); resp.StatusCode != 413 {
		t.Fatalf("got %d, want 413", resp.StatusCode)
	}
}

func TestFreeSpaceFloor(t *testing.T) {
	e := newEnv(t, func(o *Options) { o.MinFreeBytes = 1 << 60 })
	if resp, _ := e.prepare("1234", one("a.txt", 3)); resp.StatusCode != 507 {
		t.Fatalf("got %d, want 507", resp.StatusCode)
	}
}

func TestSecondSessionIsBlocked(t *testing.T) {
	e := newEnv(t, nil)
	if resp, _ := e.prepare("1234", one("a.txt", 3)); resp.StatusCode != 200 {
		t.Fatal("first session refused")
	}
	if resp, _ := e.prepare("1234", one("b.txt", 3)); resp.StatusCode != 409 {
		t.Fatalf("got %d, want 409", resp.StatusCode)
	}
}

func TestSessionCannotBeUsedTwice(t *testing.T) {
	e := newEnv(t, func(o *Options) {})
	files := map[string]fileReq{
		"f1": {ID: "f1", FileName: "a.txt", Size: 1},
		"f2": {ID: "f2", FileName: "b.txt", Size: 1},
	}
	_, out := e.prepare("1234", files)
	sid, tok := ids(out)
	if code := e.upload(sid, "f1", tok, []byte("x")); code != 200 {
		t.Fatalf("first upload: %d", code)
	}
	if code := e.upload(sid, "f1", tok, []byte("x")); code != 409 {
		t.Fatalf("replayed upload: got %d, want 409", code)
	}
}

func TestLastUploadFreesTheSession(t *testing.T) {
	e := newEnv(t, nil)
	_, out := e.prepare("1234", one("a.txt", 1))
	sid, tok := ids(out)
	e.upload(sid, "f1", tok, []byte("x"))
	if resp, _ := e.prepare("1234", one("b.txt", 1)); resp.StatusCode != 200 {
		t.Fatalf("new session after completion: got %d", resp.StatusCode)
	}
}

func TestRegisterAnswersWithOwnInfo(t *testing.T) {
	e := newEnv(t, nil)
	body := strings.NewReader(`{"alias":"phone","fingerprint":"ffff","version":"2.0"}`)
	resp, err := http.Post(e.srv.URL+"/api/localsend/v2/register", "application/json", body)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var info DeviceInfo
	json.NewDecoder(resp.Body).Decode(&info)
	if resp.StatusCode != 200 || info.Fingerprint != "abc123" {
		t.Fatalf("got %d %+v", resp.StatusCode, info)
	}
}

func TestIsLAN(t *testing.T) {
	for ip, want := range map[string]bool{
		"192.168.1.20": true, "10.0.0.5": true, "172.16.3.1": true, "127.0.0.1": true,
		"8.8.8.8": false, "1.1.1.1": false, "not-an-ip": false,
	} {
		if got := isLAN(ip); got != want {
			t.Errorf("isLAN(%s) = %v, want %v", ip, got, want)
		}
	}
}

func TestGlobalPinCap(t *testing.T) {
	e := newEnv(t, nil)
	// spread wrong guesses over many "clients" by filling the limiter directly
	srv := New(Options{Settings: e.set}, "x")
	for i := 0; i < pinGlobalMax; i++ {
		srv.pins.Fail("10.0.0." + string(rune('a'+i%26)) + string(rune('a'+i/26)))
	}
	if srv.pins.Allowed("192.168.9.9") {
		t.Fatal("a new client was allowed after the global cap")
	}
}
