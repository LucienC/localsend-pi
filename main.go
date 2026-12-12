// Command localsend-pi is a receive-only LocalSend server with a small admin UI.
//
//	localsend-pi receiver          accept files from LocalSend apps on the LAN
//	localsend-pi admin             serve the management UI (HTTPS by default)
//	localsend-pi hash-password     print a bcrypt hash of a password read from stdin
//	localsend-pi healthcheck <receiver|admin>
package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/crypto/bcrypt"

	"github.com/LucienC/localsend-pi/internal/admin"
	"github.com/LucienC/localsend-pi/internal/config"
	"github.com/LucienC/localsend-pi/internal/receiver"
	"github.com/LucienC/localsend-pi/internal/tlsutil"
	"github.com/LucienC/localsend-pi/internal/txlog"
)

const maxLogEntries = 1000

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	var err error
	switch os.Args[1] {
	case "receiver":
		err = runReceiver()
	case "admin":
		err = runAdmin()
	case "hash-password":
		err = hashPassword()
	case "healthcheck":
		err = healthcheck(os.Args[2:])
	default:
		usage()
	}
	if err != nil {
		slog.Error("fatal", "err", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: localsend-pi receiver | admin | hash-password | healthcheck <receiver|admin>")
	os.Exit(2)
}

func env(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

func envInt(key string, def int64) (int64, error) {
	v := os.Getenv(key)
	if v == "" {
		return def, nil
	}
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil || n < 0 {
		return 0, fmt.Errorf("%s must be a non-negative integer", key)
	}
	return n, nil
}

type common struct {
	dataDir, receiveDir string
	maxFile, minFree    int64
	settings            *config.Store
	log                 *txlog.Log
}

func loadCommon() (*common, error) {
	c := &common{
		dataDir:    env("LOCALSEND_DATA_DIR", "/data"),
		receiveDir: env("LOCALSEND_RECEIVE_DIR", "/received"),
	}
	var err error
	if c.maxFile, err = envInt("LOCALSEND_MAX_FILE_BYTES", 2<<30); err != nil {
		return nil, err
	}
	if c.minFree, err = envInt("LOCALSEND_MIN_FREE_BYTES", 5<<30); err != nil {
		return nil, err
	}
	if c.settings, err = config.Open(filepath.Join(c.dataDir, "config.json")); err != nil {
		return nil, fmt.Errorf("open settings: %w", err)
	}
	if c.log, err = txlog.Open(filepath.Join(c.dataDir, "transfers.jsonl"), maxLogEntries); err != nil {
		return nil, fmt.Errorf("open transfer log: %w", err)
	}
	return c, nil
}

func runReceiver() error {
	c, err := loadCommon()
	if err != nil {
		return err
	}
	port, err := envInt("LOCALSEND_PORT", 53317)
	if err != nil {
		return err
	}
	if err := c.settings.SeedPin(os.Getenv("LOCALSEND_INITIAL_PIN")); err != nil {
		return fmt.Errorf("seed PIN: %w", err)
	}
	cert, fp, err := tlsutil.LoadOrCreate(filepath.Join(c.dataDir, "cert.pem"), filepath.Join(c.dataDir, "key.pem"))
	if err != nil {
		return fmt.Errorf("certificate: %w", err)
	}
	srv := receiver.New(receiver.Options{
		Port:         int(port),
		DataDir:      c.dataDir,
		ReceiveDir:   c.receiveDir,
		MaxFileBytes: c.maxFile,
		MinFreeBytes: c.minFree,
		Settings:     c.settings,
		Log:          c.log,
	}, fp)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	slog.Info("receiver starting", "port", port, "fingerprint", fp[:12]+"...", "pinSet", c.settings.PinSet())

	errc := make(chan error, 2)
	go func() { errc <- srv.Serve(ctx, cert) }()
	go func() {
		// Discovery is best effort: a phone can still reach us by IP scan
		// if multicast is unavailable.
		if err := srv.RunDiscovery(ctx); err != nil {
			slog.Warn("discovery stopped", "err", err)
		}
	}()
	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
		return nil
	}
}

func runAdmin() error {
	c, err := loadCommon()
	if err != nil {
		return err
	}
	// Optional: a bcrypt hash that wins over the password chosen in the UI.
	hash := strings.TrimSpace(os.Getenv("ADMIN_PASSWORD_HASH"))
	if hash != "" {
		if _, err := bcrypt.Cost([]byte(hash)); err != nil {
			return fmt.Errorf("ADMIN_PASSWORD_HASH is not a valid bcrypt hash (quote it in .env: single quotes keep the $ signs)")
		}
	}
	proxies, err := parseProxies(os.Getenv("ADMIN_TRUSTED_PROXY"))
	if err != nil {
		return err
	}
	srv := admin.New(admin.Options{
		PasswordHash:   hash,
		ReceiveDir:     c.receiveDir,
		MaxFileBytes:   c.maxFile,
		MinFreeBytes:   c.minFree,
		Settings:       c.settings,
		Log:            c.log,
		TrustedProxies: proxies,
	})
	addr := env("ADMIN_ADDR", ":8080")
	httpSrv := &http.Server{
		Addr:              addr,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	useTLS := adminTLS()
	if useTLS {
		certPath := env("ADMIN_TLS_CERT", filepath.Join(c.dataDir, "admin-cert.pem"))
		keyPath := env("ADMIN_TLS_KEY", filepath.Join(c.dataDir, "admin-key.pem"))
		cert, _, err := tlsutil.LoadOrCreate(certPath, keyPath)
		if err != nil {
			return fmt.Errorf("admin certificate: %w", err)
		}
		httpSrv.TLSConfig = &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go func() {
		<-ctx.Done()
		shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = httpSrv.Shutdown(shutdown)
	}()
	needSetup := hash == "" && c.settings.AdminHash() == ""
	slog.Info("admin starting", "addr", addr, "tls", useTLS, "needsFirstRunSetup", needSetup)
	if useTLS {
		err = httpSrv.ListenAndServeTLS("", "")
	} else {
		err = httpSrv.ListenAndServe()
	}
	if err != nil && err != http.ErrServerClosed {
		return err
	}
	return nil
}

// adminTLS reports whether the admin serves HTTPS itself (the default).
// ADMIN_TLS=off serves plain HTTP, for use behind a reverse proxy that
// terminates TLS.
func adminTLS() bool {
	switch strings.ToLower(os.Getenv("ADMIN_TLS")) {
	case "off", "false", "0", "no":
		return false
	}
	return true
}

// parseProxies reads a comma-separated list of IPs or CIDRs.
func parseProxies(v string) ([]*net.IPNet, error) {
	var out []*net.IPNet
	for _, part := range strings.Split(v, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if !strings.Contains(part, "/") {
			if ip := net.ParseIP(part); ip != nil && ip.To4() != nil {
				part += "/32"
			} else if ip != nil {
				part += "/128"
			}
		}
		_, n, err := net.ParseCIDR(part)
		if err != nil {
			return nil, fmt.Errorf("ADMIN_TRUSTED_PROXY: %q is not an IP or CIDR", part)
		}
		out = append(out, n)
	}
	return out, nil
}

func hashPassword() error {
	fmt.Fprint(os.Stderr, "Password (will be visible): ")
	line, err := bufio.NewReader(os.Stdin).ReadString('\n')
	if err != nil && line == "" {
		return fmt.Errorf("read password: %w", err)
	}
	pw := strings.TrimRight(line, "\r\n")
	if len(pw) < 12 {
		return fmt.Errorf("use at least 12 characters")
	}
	h, err := bcrypt.GenerateFromPassword([]byte(pw), bcrypt.DefaultCost)
	if err != nil {
		return err
	}
	fmt.Println(string(h))
	return nil
}

func healthcheck(args []string) error {
	if len(args) != 1 {
		usage()
	}
	client := &http.Client{
		Timeout:   4 * time.Second,
		Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}},
	}
	var url string
	switch args[0] {
	case "receiver":
		port, _ := envInt("LOCALSEND_PORT", 53317)
		url = fmt.Sprintf("https://127.0.0.1:%d/api/localsend/v2/info", port)
	case "admin":
		_, port, _ := strings.Cut(env("ADMIN_ADDR", ":8080"), ":")
		scheme := "https"
		if !adminTLS() {
			scheme = "http"
		}
		url = scheme + "://127.0.0.1:" + port + "/healthz"
	default:
		usage()
	}
	resp, err := client.Get(url)
	if err != nil {
		return err
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("healthcheck: status %d", resp.StatusCode)
	}
	return nil
}
