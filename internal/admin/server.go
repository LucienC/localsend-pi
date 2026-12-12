// Package admin serves the management UI: transfer log, received files,
// disk usage and settings. It never touches the network protocol; it only
// reads and writes the shared data volume.
package admin

import (
	"crypto/rand"
	"embed"
	"encoding/hex"
	"encoding/json"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/bcrypt"

	"github.com/LucienC/localsend-pi/internal/config"
	"github.com/LucienC/localsend-pi/internal/store"
	"github.com/LucienC/localsend-pi/internal/txlog"
)

//go:embed web
var webFS embed.FS

const (
	cookieName   = "lsp_session"
	sessionTTL   = 12 * time.Hour
	loginMaxFail = 5
	loginLockout = 10 * time.Minute
)

type Options struct {
	PasswordHash string // bcrypt hash of the admin password
	ReceiveDir   string
	MaxFileBytes int64
	MinFreeBytes int64
	Settings     *config.Store
	Log          *txlog.Log
	Logger       *slog.Logger
}

type Server struct {
	opt Options
	log *slog.Logger

	mu       sync.Mutex
	sessions map[string]time.Time
	fails    map[string]*loginState
}

type loginState struct {
	n           int
	lockedUntil time.Time
}

func New(opt Options) *Server {
	if opt.Logger == nil {
		opt.Logger = slog.Default()
	}
	return &Server{opt: opt, log: opt.Logger, sessions: map[string]time.Time{}, fails: map[string]*loginState{}}
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	web, _ := fs.Sub(webFS, "web")
	mux.Handle("GET /", noStore(http.FileServerFS(web)))
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("ok")) })
	mux.HandleFunc("POST /api/login", s.handleLogin)
	mux.HandleFunc("POST /api/logout", s.auth(s.handleLogout))
	mux.HandleFunc("GET /api/status", s.auth(s.handleStatus))
	mux.HandleFunc("GET /api/transfers", s.auth(s.handleTransfers))
	mux.HandleFunc("GET /api/files", s.auth(s.handleFiles))
	mux.HandleFunc("GET /api/files/download", s.auth(s.handleDownload))
	mux.HandleFunc("DELETE /api/files", s.auth(s.handleDelete))
	mux.HandleFunc("PUT /api/settings", s.auth(s.handleSettings))
	return securityHeaders(mux)
}

func noStore(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		next.ServeHTTP(w, r)
	})
}

func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'")
		next.ServeHTTP(w, r)
	})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func errJSON(w http.ResponseWriter, status int, m string) {
	writeJSON(w, status, map[string]string{"error": m})
}

// clientIP uses the rightmost X-Forwarded-For entry (the one the reverse
// proxy appended), falling back to the connection address.
func clientIP(r *http.Request) string {
	if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
		parts := strings.Split(xff, ",")
		return strings.TrimSpace(parts[len(parts)-1])
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

// sameOrigin blocks cross-site requests that change state. SameSite=Strict
// cookies are the first defence; this checks the Origin header as a second.
func sameOrigin(r *http.Request) bool {
	origin := r.Header.Get("Origin")
	if origin == "" {
		return true // non-browser client or same-origin GET
	}
	u, err := url.Parse(origin)
	if err != nil {
		return false
	}
	host := r.Header.Get("X-Forwarded-Host")
	if host == "" {
		host = r.Host
	}
	return u.Host == host
}

func (s *Server) newSession() string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	tok := hex.EncodeToString(b)
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	for k, exp := range s.sessions { // drop expired sessions
		if now.After(exp) {
			delete(s.sessions, k)
		}
	}
	s.sessions[tok] = now.Add(sessionTTL)
	return tok
}

func (s *Server) validSession(r *http.Request) (string, bool) {
	c, err := r.Cookie(cookieName)
	if err != nil {
		return "", false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	exp, ok := s.sessions[c.Value]
	if !ok || time.Now().After(exp) {
		delete(s.sessions, c.Value)
		return "", false
	}
	return c.Value, true
}

func (s *Server) auth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if _, ok := s.validSession(r); !ok {
			errJSON(w, http.StatusUnauthorized, "not logged in")
			return
		}
		if r.Method != http.MethodGet && !sameOrigin(r) {
			errJSON(w, http.StatusForbidden, "cross-origin request refused")
			return
		}
		next(w, r)
	}
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	if !sameOrigin(r) {
		errJSON(w, http.StatusForbidden, "cross-origin request refused")
		return
	}
	ip := clientIP(r)
	s.mu.Lock()
	st := s.fails[ip]
	if st != nil && time.Now().Before(st.lockedUntil) {
		s.mu.Unlock()
		errJSON(w, http.StatusTooManyRequests, "too many attempts, try again later")
		return
	}
	s.mu.Unlock()

	var body struct {
		Password string `json:"password"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&body); err != nil {
		errJSON(w, http.StatusBadRequest, "invalid request")
		return
	}
	ok := s.opt.PasswordHash != "" &&
		bcrypt.CompareHashAndPassword([]byte(s.opt.PasswordHash), []byte(body.Password)) == nil
	s.mu.Lock()
	if !ok {
		if st == nil {
			st = &loginState{}
			s.fails[ip] = st
		}
		st.n++
		if st.n >= loginMaxFail {
			st.n = 0
			st.lockedUntil = time.Now().Add(loginLockout)
		}
		s.mu.Unlock()
		time.Sleep(500 * time.Millisecond)
		errJSON(w, http.StatusUnauthorized, "wrong password")
		return
	}
	delete(s.fails, ip)
	s.mu.Unlock()

	http.SetCookie(w, &http.Cookie{
		Name:     cookieName,
		Value:    s.newSession(),
		Path:     "/",
		MaxAge:   int(sessionTTL.Seconds()),
		HttpOnly: true,
		Secure:   r.TLS != nil || r.Header.Get("X-Forwarded-Proto") == "https",
		SameSite: http.SameSiteStrictMode,
	})
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	if tok, ok := s.validSession(r); ok {
		s.mu.Lock()
		delete(s.sessions, tok)
		s.mu.Unlock()
	}
	http.SetCookie(w, &http.Cookie{Name: cookieName, Path: "/", MaxAge: -1, HttpOnly: true})
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request) {
	disk, err := store.Usage(s.opt.ReceiveDir)
	if err != nil {
		s.log.Error("disk usage", "err", err)
	}
	set := s.opt.Settings.Get()
	writeJSON(w, http.StatusOK, map[string]any{
		"alias":        set.Alias,
		"pinSet":       set.PinHash != "",
		"disk":         disk,
		"maxFileBytes": s.opt.MaxFileBytes,
		"minFreeBytes": s.opt.MinFreeBytes,
	})
}

func (s *Server) handleTransfers(w http.ResponseWriter, r *http.Request) {
	entries, err := s.opt.Log.Read(200)
	if err != nil {
		errJSON(w, http.StatusInternalServerError, "cannot read the transfer log")
		return
	}
	if entries == nil {
		entries = []txlog.Entry{}
	}
	writeJSON(w, http.StatusOK, entries)
}

func (s *Server) handleFiles(w http.ResponseWriter, r *http.Request) {
	files, err := store.List(s.opt.ReceiveDir)
	if err != nil {
		errJSON(w, http.StatusInternalServerError, "cannot list files")
		return
	}
	writeJSON(w, http.StatusOK, files)
}

func (s *Server) handleDownload(w http.ResponseWriter, r *http.Request) {
	p, err := store.Resolve(s.opt.ReceiveDir, r.URL.Query().Get("name"))
	if err != nil {
		errJSON(w, http.StatusNotFound, "file not found")
		return
	}
	f, err := os.Open(p)
	if err != nil {
		errJSON(w, http.StatusNotFound, "file not found")
		return
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		errJSON(w, http.StatusInternalServerError, "cannot read file")
		return
	}
	name := r.URL.Query().Get("name")
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", "attachment; filename*=UTF-8''"+url.PathEscape(name))
	http.ServeContent(w, r, name, info.ModTime(), f)
}

func (s *Server) handleDelete(w http.ResponseWriter, r *http.Request) {
	p, err := store.Resolve(s.opt.ReceiveDir, r.URL.Query().Get("name"))
	if err != nil {
		errJSON(w, http.StatusNotFound, "file not found")
		return
	}
	if err := os.Remove(p); err != nil {
		errJSON(w, http.StatusInternalServerError, "cannot delete file")
		return
	}
	s.log.Info("file deleted", "name", r.URL.Query().Get("name"))
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handleSettings(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Alias *string `json:"alias"`
		Pin   *string `json:"pin"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&body); err != nil {
		errJSON(w, http.StatusBadRequest, "invalid request")
		return
	}
	if body.Alias == nil && body.Pin == nil {
		errJSON(w, http.StatusBadRequest, "nothing to change")
		return
	}
	if err := s.opt.Settings.Update(body.Alias, body.Pin); err != nil {
		switch err {
		case config.ErrBadAlias, config.ErrBadPin:
			errJSON(w, http.StatusBadRequest, err.Error())
		default:
			s.log.Error("save settings", "err", err)
			errJSON(w, http.StatusInternalServerError, "cannot save settings")
		}
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}
