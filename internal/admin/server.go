// Package admin serves the management UI: transfer log, received files,
// disk usage and settings. It never touches the network protocol; it only
// reads and writes the shared data volume.
package admin

import (
	"crypto/rand"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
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
	"github.com/LucienC/localsend-pi/internal/ratelimit"
	"github.com/LucienC/localsend-pi/internal/store"
	"github.com/LucienC/localsend-pi/internal/txlog"
)

//go:embed web
var webFS embed.FS

// failDelay slows down password guessing; tests set it to zero.
var failDelay = 500 * time.Millisecond

const (
	cookieName   = "lsp_session"
	sessionTTL   = 12 * time.Hour
	loginMaxFail = 5
	loginLockout = 10 * time.Minute
	globalMax    = 30
	globalWindow = time.Hour
)

type Options struct {
	// PasswordHash is a bcrypt hash from the environment. When set it wins over
	// the password chosen in the UI, and the UI cannot change it.
	PasswordHash string
	ReceiveDir   string
	MaxFileBytes int64
	MinFreeBytes int64
	Settings     *config.Store
	Log          *txlog.Log
	Logger       *slog.Logger
	// TrustedProxies are the addresses of reverse proxies whose X-Forwarded-*
	// headers are believed. Empty means no header is trusted.
	TrustedProxies []*net.IPNet
}

type Server struct {
	opt    Options
	log    *slog.Logger
	logins *ratelimit.Limiter

	mu       sync.Mutex
	sessions map[string]time.Time
}

func New(opt Options) *Server {
	if opt.Logger == nil {
		opt.Logger = slog.Default()
	}
	return &Server{
		opt: opt, log: opt.Logger,
		sessions: map[string]time.Time{},
		logins:   &ratelimit.Limiter{MaxPerKey: loginMaxFail, Lockout: loginLockout, MaxGlobal: globalMax, GlobalWindow: globalWindow},
	}
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	web, _ := fs.Sub(webFS, "web")
	mux.Handle("GET /", noStore(http.FileServerFS(web)))
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("ok")) })
	mux.HandleFunc("GET /api/session", s.handleSession)
	mux.HandleFunc("POST /api/setup", s.handleSetup)
	mux.HandleFunc("POST /api/login", s.handleLogin)
	mux.HandleFunc("POST /api/logout", s.auth(s.handleLogout))
	mux.HandleFunc("POST /api/password", s.auth(s.handlePassword))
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

func (s *Server) fromTrustedProxy(r *http.Request) bool {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return false
	}
	ip := net.ParseIP(host)
	for _, n := range s.opt.TrustedProxies {
		if ip != nil && n.Contains(ip) {
			return true
		}
	}
	return false
}

// clientIP is the address of the browser. Forwarded headers are believed only
// when the request really comes from a configured reverse proxy; then the
// rightmost X-Forwarded-For entry (the one the proxy appended) is used.
func (s *Server) clientIP(r *http.Request) string {
	if s.fromTrustedProxy(r) {
		if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
			parts := strings.Split(xff, ",")
			return strings.TrimSpace(parts[len(parts)-1])
		}
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

func (s *Server) secureRequest(r *http.Request) bool {
	return r.TLS != nil || (s.fromTrustedProxy(r) && r.Header.Get("X-Forwarded-Proto") == "https")
}

// sameOrigin blocks cross-site requests that change state. SameSite=Strict
// cookies are the first defence; this checks the Origin header as a second.
func (s *Server) sameOrigin(r *http.Request) bool {
	origin := r.Header.Get("Origin")
	if origin == "" {
		return true // non-browser client or same-origin GET
	}
	u, err := url.Parse(origin)
	if err != nil {
		return false
	}
	host := r.Host
	if s.fromTrustedProxy(r) {
		if fh := r.Header.Get("X-Forwarded-Host"); fh != "" {
			host = fh
		}
	}
	return u.Host == host
}

// effectiveHash is the environment hash if set, else the one chosen in the UI.
func (s *Server) effectiveHash() string {
	if s.opt.PasswordHash != "" {
		return s.opt.PasswordHash
	}
	return s.opt.Settings.AdminHash()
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

func (s *Server) startSession(w http.ResponseWriter, r *http.Request) {
	http.SetCookie(w, &http.Cookie{
		Name:     cookieName,
		Value:    s.newSession(),
		Path:     "/",
		MaxAge:   int(sessionTTL.Seconds()),
		HttpOnly: true,
		Secure:   s.secureRequest(r),
		SameSite: http.SameSiteStrictMode,
	})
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
		if r.Method != http.MethodGet && !s.sameOrigin(r) {
			errJSON(w, http.StatusForbidden, "cross-origin request refused")
			return
		}
		next(w, r)
	}
}

// handleSession tells the page which screen to show.
func (s *Server) handleSession(w http.ResponseWriter, r *http.Request) {
	state := "login"
	switch {
	case s.effectiveHash() == "":
		state = "setup"
	default:
		if _, ok := s.validSession(r); ok {
			state = "ok"
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"state": state, "passwordManaged": s.opt.PasswordHash != ""})
}

// handleSetup sets the admin password the first time, when none exists yet.
func (s *Server) handleSetup(w http.ResponseWriter, r *http.Request) {
	if !s.sameOrigin(r) {
		errJSON(w, http.StatusForbidden, "cross-origin request refused")
		return
	}
	var body struct {
		Password string `json:"password"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&body); err != nil {
		errJSON(w, http.StatusBadRequest, "invalid request")
		return
	}
	if s.opt.PasswordHash != "" {
		errJSON(w, http.StatusConflict, "the password is set by the environment")
		return
	}
	if err := s.opt.Settings.SetAdminPassword(body.Password, true); err != nil {
		switch {
		case errors.Is(err, config.ErrAdminPasswordSet):
			errJSON(w, http.StatusConflict, "a password is already set")
		case errors.Is(err, config.ErrBadAdminPassword):
			errJSON(w, http.StatusBadRequest, err.Error())
		default:
			s.log.Error("save admin password", "err", err)
			errJSON(w, http.StatusInternalServerError, "cannot save the password")
		}
		return
	}
	s.log.Info("admin password set through the first-run setup")
	s.startSession(w, r)
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) checkPassword(pw string) bool {
	h := s.effectiveHash()
	return h != "" && bcrypt.CompareHashAndPassword([]byte(h), []byte(pw)) == nil
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	if !s.sameOrigin(r) {
		errJSON(w, http.StatusForbidden, "cross-origin request refused")
		return
	}
	ip := s.clientIP(r)
	if !s.logins.Allowed(ip) {
		errJSON(w, http.StatusTooManyRequests, "too many attempts, try again later")
		return
	}
	var body struct {
		Password string `json:"password"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&body); err != nil {
		errJSON(w, http.StatusBadRequest, "invalid request")
		return
	}
	if !s.checkPassword(body.Password) {
		s.logins.Fail(ip)
		time.Sleep(failDelay)
		errJSON(w, http.StatusUnauthorized, "wrong password")
		return
	}
	s.logins.Success(ip)
	s.startSession(w, r)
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

// handlePassword changes the admin password after checking the current one.
func (s *Server) handlePassword(w http.ResponseWriter, r *http.Request) {
	if s.opt.PasswordHash != "" {
		errJSON(w, http.StatusConflict, "the password is set by the environment (ADMIN_PASSWORD_HASH)")
		return
	}
	var body struct {
		Current string `json:"current"`
		New     string `json:"new"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&body); err != nil {
		errJSON(w, http.StatusBadRequest, "invalid request")
		return
	}
	ip := s.clientIP(r)
	if !s.logins.Allowed(ip) {
		errJSON(w, http.StatusTooManyRequests, "too many attempts, try again later")
		return
	}
	if !s.checkPassword(body.Current) {
		s.logins.Fail(ip)
		errJSON(w, http.StatusUnauthorized, "current password is wrong")
		return
	}
	s.logins.Success(ip)
	if err := s.opt.Settings.SetAdminPassword(body.New, false); err != nil {
		if errors.Is(err, config.ErrBadAdminPassword) {
			errJSON(w, http.StatusBadRequest, err.Error())
			return
		}
		s.log.Error("save admin password", "err", err)
		errJSON(w, http.StatusInternalServerError, "cannot save the password")
		return
	}
	// every other session ends; this one continues
	cur, _ := s.validSession(r)
	s.mu.Lock()
	for k := range s.sessions {
		if k != cur {
			delete(s.sessions, k)
		}
	}
	s.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request) {
	disk, err := store.Usage(s.opt.ReceiveDir)
	if err != nil {
		s.log.Error("disk usage", "err", err)
	}
	set := s.opt.Settings.Get()
	writeJSON(w, http.StatusOK, map[string]any{
		"alias":           set.Alias,
		"pinSet":          set.PinHash != "",
		"passwordManaged": s.opt.PasswordHash != "",
		"disk":            disk,
		"maxFileBytes":    s.opt.MaxFileBytes,
		"minFreeBytes":    s.opt.MinFreeBytes,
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
