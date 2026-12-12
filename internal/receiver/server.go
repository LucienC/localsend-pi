// Package receiver implements the receiving side of the LocalSend v2
// protocol: discovery, device info, prepare-upload and upload.
package receiver

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/LucienC/localsend-pi/internal/config"
	"github.com/LucienC/localsend-pi/internal/store"
	"github.com/LucienC/localsend-pi/internal/txlog"
)

const (
	protocolVersion = "2.0"
	deviceModel     = "localsend-pi"
	deviceType      = "server"
	maxFilesPerSess = 1000
	sessionIdle     = 10 * time.Minute
	pinMaxFails     = 5
	pinLockout      = 15 * time.Minute
)

// Options configure a Server.
type Options struct {
	Port         int
	DataDir      string // certificate, config, log
	ReceiveDir   string
	MaxFileBytes int64
	MinFreeBytes int64
	Settings     *config.Store
	Log          *txlog.Log
	Logger       *slog.Logger
}

// DeviceInfo is the LocalSend device description.
type DeviceInfo struct {
	Alias       string `json:"alias"`
	Version     string `json:"version"`
	DeviceModel string `json:"deviceModel,omitempty"`
	DeviceType  string `json:"deviceType,omitempty"`
	Fingerprint string `json:"fingerprint"`
	Port        int    `json:"port,omitempty"`
	Protocol    string `json:"protocol,omitempty"`
	Download    bool   `json:"download"`
	Announce    bool   `json:"announce,omitempty"`
}

type fileReq struct {
	ID       string `json:"id"`
	FileName string `json:"fileName"`
	Size     int64  `json:"size"`
	FileType string `json:"fileType"`
}

type prepareReq struct {
	Info  DeviceInfo         `json:"info"`
	Files map[string]fileReq `json:"files"`
}

type sessionFile struct {
	name      string
	size      int64
	token     string
	uploading bool
	done      bool
}

type session struct {
	id      string
	ip      string
	sender  string
	files   map[string]*sessionFile
	last    time.Time
	pending int // files not yet uploaded
}

type pinState struct {
	fails       int
	lockedUntil time.Time
}

type Server struct {
	opt         Options
	fingerprint string
	log         *slog.Logger

	mu       sync.Mutex
	sess     *session
	pinFails map[string]*pinState
}

func New(opt Options, fingerprint string) *Server {
	if opt.Logger == nil {
		opt.Logger = slog.Default()
	}
	return &Server{opt: opt, fingerprint: fingerprint, log: opt.Logger, pinFails: map[string]*pinState{}}
}

func (s *Server) info() DeviceInfo {
	return DeviceInfo{
		Alias:       s.opt.Settings.Get().Alias,
		Version:     protocolVersion,
		DeviceModel: deviceModel,
		DeviceType:  deviceType,
		Fingerprint: s.fingerprint,
		Port:        s.opt.Port,
		Protocol:    "https",
		Download:    false,
	}
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/localsend/v2/info", s.handleInfo)
	mux.HandleFunc("POST /api/localsend/v2/register", s.handleRegister)
	mux.HandleFunc("POST /api/localsend/v2/prepare-upload", s.handlePrepare)
	mux.HandleFunc("POST /api/localsend/v2/upload", s.handleUpload)
	mux.HandleFunc("POST /api/localsend/v2/cancel", s.handleCancel)
	return s.lanOnly(mux)
}

// Serve runs the HTTPS server until ctx is cancelled.
func (s *Server) Serve(ctx context.Context, cert tls.Certificate) error {
	srv := &http.Server{
		Addr:              fmt.Sprintf(":%d", s.opt.Port),
		Handler:           s.Handler(),
		TLSConfig:         &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12},
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	go func() {
		<-ctx.Done()
		shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdown)
	}()
	err := srv.ListenAndServeTLS("", "")
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

// lanOnly rejects requests that do not come from a private, loopback or
// link-local address. The firewall is the real barrier; this is a second one.
func (s *Server) lanOnly(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !isLAN(remoteIP(r)) {
			writeJSON(w, http.StatusForbidden, map[string]string{"message": "forbidden"})
			return
		}
		next.ServeHTTP(w, r)
	})
}

func remoteIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

func isLAN(host string) bool {
	ip := net.ParseIP(host)
	if ip == nil {
		return false
	}
	return ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast()
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func msg(w http.ResponseWriter, status int, m string) {
	writeJSON(w, status, map[string]string{"message": m})
}

func (s *Server) handleInfo(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.info())
}

// handleRegister is called by senders that discovered us (by multicast or by
// scanning the network). We answer with our own device info.
func (s *Server) handleRegister(w http.ResponseWriter, r *http.Request) {
	var peer DeviceInfo
	_ = json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&peer)
	if peer.Fingerprint != "" && peer.Fingerprint == s.fingerprint {
		msg(w, http.StatusBadRequest, "self-registration")
		return
	}
	writeJSON(w, http.StatusOK, s.info())
}

// pinAllowed reports whether ip may try a PIN right now.
func (s *Server) pinAllowed(ip string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.pinFails[ip]
	return st == nil || time.Now().After(st.lockedUntil)
}

func (s *Server) pinResult(ip string, ok bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if ok {
		delete(s.pinFails, ip)
		return
	}
	st := s.pinFails[ip]
	if st == nil {
		st = &pinState{}
		s.pinFails[ip] = st
	}
	if time.Now().After(st.lockedUntil) && st.fails >= pinMaxFails {
		st.fails = 0
	}
	st.fails++
	if st.fails >= pinMaxFails {
		st.lockedUntil = time.Now().Add(pinLockout)
	}
}

func cleanLabel(v string, max int) string {
	v = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, v)
	if rs := []rune(v); len(rs) > max {
		v = string(rs[:max])
	}
	return v
}

func (s *Server) record(e txlog.Entry) {
	if s.opt.Log == nil {
		return
	}
	if err := s.opt.Log.Append(e); err != nil {
		s.log.Error("write transfer log", "err", err)
	}
}

func randomHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}

func (s *Server) handlePrepare(w http.ResponseWriter, r *http.Request) {
	ip := remoteIP(r)
	var req prepareReq
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<20)).Decode(&req); err != nil {
		msg(w, http.StatusBadRequest, "invalid request body")
		return
	}
	sender := cleanLabel(req.Info.Alias, 64)
	if sender == "" {
		sender = "unknown"
	}

	// PIN first: nothing else is revealed to someone without it.
	if !s.pinAllowed(ip) {
		s.record(txlog.Entry{Sender: sender, IP: ip, Result: "rejected", Detail: "too many wrong PINs"})
		msg(w, http.StatusTooManyRequests, "too many attempts")
		return
	}
	pin := r.URL.Query().Get("pin")
	if !s.opt.Settings.PinSet() {
		msg(w, http.StatusForbidden, "receiver has no PIN configured")
		return
	}
	if pin == "" {
		msg(w, http.StatusUnauthorized, "PIN required")
		return
	}
	if !s.opt.Settings.CheckPin(pin) {
		s.pinResult(ip, false)
		s.record(txlog.Entry{Sender: sender, IP: ip, Result: "rejected", Detail: "wrong PIN"})
		msg(w, http.StatusUnauthorized, "invalid PIN")
		return
	}
	s.pinResult(ip, true)

	if len(req.Files) == 0 || len(req.Files) > maxFilesPerSess {
		msg(w, http.StatusBadRequest, "invalid number of files")
		return
	}
	var total int64
	files := make(map[string]*sessionFile, len(req.Files))
	tokens := make(map[string]string, len(req.Files))
	for id, f := range req.Files {
		name, err := store.SanitizeName(f.FileName)
		if err != nil || id == "" || f.Size < 0 {
			msg(w, http.StatusBadRequest, "invalid file entry")
			return
		}
		if f.Size > s.opt.MaxFileBytes {
			s.record(txlog.Entry{Sender: sender, IP: ip, File: name, Size: f.Size, Result: "rejected", Detail: "file too large"})
			msg(w, http.StatusRequestEntityTooLarge, "file too large")
			return
		}
		total += f.Size
		tok := randomHex(16)
		files[id] = &sessionFile{name: name, size: f.Size, token: tok}
		tokens[id] = tok
	}
	free, err := store.Free(s.opt.ReceiveDir)
	if err != nil || free-total < s.opt.MinFreeBytes {
		s.record(txlog.Entry{Sender: sender, IP: ip, Size: total, Result: "rejected", Detail: "not enough free disk space"})
		msg(w, http.StatusInsufficientStorage, "not enough free disk space")
		return
	}

	s.mu.Lock()
	if s.sess != nil && time.Since(s.sess.last) < sessionIdle {
		s.mu.Unlock()
		msg(w, http.StatusConflict, "another transfer is in progress")
		return
	}
	sess := &session{id: randomHex(16), ip: ip, sender: sender, files: files, last: time.Now(), pending: len(files)}
	s.sess = sess
	s.mu.Unlock()

	writeJSON(w, http.StatusOK, map[string]any{"sessionId": sess.id, "files": tokens})
}

func (s *Server) handleUpload(w http.ResponseWriter, r *http.Request) {
	ip := remoteIP(r)
	q := r.URL.Query()
	sessionID, fileID, token := q.Get("sessionId"), q.Get("fileId"), q.Get("token")

	s.mu.Lock()
	sess := s.sess
	var f *sessionFile
	if sess != nil && sess.id == sessionID && sess.ip == ip {
		f = sess.files[fileID]
	}
	if f == nil || subtle.ConstantTimeCompare([]byte(f.token), []byte(token)) != 1 {
		s.mu.Unlock()
		msg(w, http.StatusForbidden, "invalid token or session")
		return
	}
	if f.done || f.uploading {
		s.mu.Unlock()
		msg(w, http.StatusConflict, "file already uploaded or in progress")
		return
	}
	f.uploading = true
	sess.last = time.Now()
	name, size, sender := f.name, f.size, sess.sender
	s.mu.Unlock()

	final, err := s.saveFile(w, r, name, size)

	s.mu.Lock()
	f.uploading = false
	sess.last = time.Now()
	if err == nil {
		f.done = true
		sess.pending--
		if sess.pending == 0 && s.sess == sess {
			s.sess = nil
		}
	}
	s.mu.Unlock()

	if err != nil {
		s.log.Warn("upload failed", "file", name, "err", err)
		s.record(txlog.Entry{Sender: sender, IP: ip, File: name, Size: size, Result: "failed", Detail: "upload interrupted or invalid"})
		msg(w, http.StatusBadRequest, "upload failed")
		return
	}
	s.record(txlog.Entry{Sender: sender, IP: ip, File: final, Size: size, Result: "ok"})
	w.WriteHeader(http.StatusOK)
}

// saveFile streams the request body to a temporary file and commits it under
// a collision-free name. It stops reading at the declared size and fails if
// the body is shorter or longer.
func (s *Server) saveFile(w http.ResponseWriter, r *http.Request, name string, size int64) (string, error) {
	incoming := filepath.Join(s.opt.ReceiveDir, store.IncomingDir)
	if err := os.MkdirAll(incoming, 0o700); err != nil {
		return "", err
	}
	tmp, err := os.CreateTemp(incoming, "upload-*")
	if err != nil {
		return "", err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName) // no-op after a successful Commit

	n, err := io.Copy(tmp, http.MaxBytesReader(w, r.Body, size))
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return "", err
	}
	if n != size {
		return "", fmt.Errorf("received %d bytes, expected %d", n, size)
	}
	if err := os.Chmod(tmpName, 0o644); err != nil {
		return "", err
	}
	return store.Commit(tmpName, s.opt.ReceiveDir, name)
}

func (s *Server) handleCancel(w http.ResponseWriter, r *http.Request) {
	ip := remoteIP(r)
	id := r.URL.Query().Get("sessionId")
	s.mu.Lock()
	if s.sess != nil && s.sess.id == id && s.sess.ip == ip {
		s.sess = nil
	}
	s.mu.Unlock()
	w.WriteHeader(http.StatusOK)
}
