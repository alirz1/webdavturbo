// Command webdavturbo is a fast WebDAV server for Synology NAS.
package main

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/term"

	"github.com/alirz1/webdavturbo/internal/admin"
	"github.com/alirz1/webdavturbo/internal/auth"
	"github.com/alirz1/webdavturbo/internal/config"
	"github.com/alirz1/webdavturbo/internal/dav"
	"github.com/alirz1/webdavturbo/internal/store"
	"github.com/alirz1/webdavturbo/internal/xferlog"
)

var version = "dev"

func usage() {
	fmt.Fprintf(os.Stderr, `WebDAV Turbo %s - fast WebDAV server

Usage:
  webdavturbo serve [-config FILE]       run the server
  webdavturbo check-config [-config FILE] validate a configuration file
  webdavturbo hash-password              read a password from stdin, print a bcrypt hash
  webdavturbo version                    print the version
`, version)
}

func main() {
	dav.Version = version
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "serve":
		err = cmdServe(os.Args[2:])
		if errors.Is(err, errReload) {
			err = reexec()
		}
	case "admin-cgi":
		err = admin.ServeCGI(os.Args[2:], version)
	case "check-config":
		err = cmdCheck(os.Args[2:])
	case "hash-password":
		err = cmdHash()
	case "version", "-version", "--version":
		fmt.Println(version)
	case "help", "-h", "--help":
		usage()
	default:
		usage()
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "webdavturbo:", err)
		os.Exit(1)
	}
}

func configFlag(args []string, name string) (string, error) {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	cfg := fs.String("config", "webdavturbo.yaml", "configuration file")
	if err := fs.Parse(args); err != nil {
		return "", err
	}
	if fs.NArg() > 0 {
		return "", fmt.Errorf("unexpected arguments: %v", fs.Args())
	}
	return *cfg, nil
}

func cmdCheck(args []string) error {
	path, err := configFlag(args, "check-config")
	if err != nil {
		return err
	}
	c, err := config.Load(path)
	if err != nil {
		return err
	}
	for _, s := range c.Shares {
		if fi, err := os.Stat(s.Path); err != nil || !fi.IsDir() {
			return fmt.Errorf("share %q: %s is not an accessible directory", s.Name, s.Path)
		}
	}
	fmt.Println("configuration OK")
	return nil
}

func cmdHash() error {
	var pass []byte
	var err error
	if term.IsTerminal(int(os.Stdin.Fd())) {
		fmt.Fprint(os.Stderr, "Password: ")
		pass, err = term.ReadPassword(int(os.Stdin.Fd()))
		fmt.Fprintln(os.Stderr)
	} else {
		var line string
		line, err = bufio.NewReader(io.LimitReader(os.Stdin, 4096)).ReadString('\n')
		if errors.Is(err, io.EOF) {
			err = nil
		}
		pass = []byte(strings.TrimRight(line, "\r\n"))
	}
	if err != nil {
		return err
	}
	if len(pass) < 8 {
		return errors.New("password must be at least 8 characters")
	}
	h, err := auth.HashPassword(string(pass))
	if err != nil {
		return err
	}
	fmt.Println(h)
	return nil
}

func parseLevel(s string) slog.Level {
	switch s {
	case "debug":
		return slog.LevelDebug
	case "warn":
		return slog.LevelWarn
	case "error":
		return slog.LevelError
	}
	return slog.LevelInfo
}

func cmdServe(args []string) error {
	path, err := configFlag(args, "serve")
	if err != nil {
		return err
	}
	c, err := config.Load(path)
	if err != nil {
		return err
	}
	log := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: parseLevel(c.Logging.Level)}))
	slog.SetDefault(log)

	st, err := store.Open(c.DataDir)
	if err != nil {
		return fmt.Errorf("open metadata store: %w", err)
	}
	defer st.Close()

	var xl *xferlog.Logger
	if c.Logging.TransferLog != "" {
		if xl, err = xferlog.Open(c.Logging.TransferLog); err != nil {
			return fmt.Errorf("open transfer log: %w", err)
		}
		defer xl.Close()
	}
	groups := auth.NewGroupResolver(time.Minute)
	authn := auth.New(c, groups)
	authn.Log = func(msg string, args ...any) { log.Info(msg, args...) }
	h, err := dav.New(dav.Options{Config: c, Store: st, Auth: authn, Groups: groups, XLog: xl, Log: log})
	if err != nil {
		return err
	}
	defer h.Close()

	var servers []*http.Server
	var listeners []net.Listener
	newServer := func() *http.Server {
		// Long idle timeouts keep connections warm for clients on high-latency
		// links (VPNs such as WireGuard), saving TCP and TLS handshakes. Large
		// HTTP/2 flow-control windows let a single stream fill a link with a
		// high bandwidth-delay product.
		var protos http.Protocols
		protos.SetHTTP1(true)
		protos.SetHTTP2(true)
		protos.SetUnencryptedHTTP2(true) // h2c with prior knowledge on plain HTTP
		return &http.Server{
			Handler:           h,
			ReadHeaderTimeout: 30 * time.Second,
			IdleTimeout:       5 * time.Minute,
			MaxHeaderBytes:    64 << 10,
			Protocols:         &protos,
			HTTP2: &http.HTTP2Config{
				MaxConcurrentStreams:          250,
				MaxReceiveBufferPerConnection: 32 << 20,
				MaxReceiveBufferPerStream:     16 << 20,
				MaxReadFrameSize:              1 << 20,
				SendPingTimeout:               30 * time.Second,
				PingTimeout:                   15 * time.Second,
			},
			ErrorLog: slog.NewLogLogger(log.Handler(), slog.LevelWarn),
		}
	}
	if c.Listen.HTTPPort != 0 {
		ln, err := net.Listen("tcp", net.JoinHostPort(c.Listen.Address, strconv.Itoa(c.Listen.HTTPPort)))
		if err != nil {
			return fmt.Errorf("listen http: %w", err)
		}
		servers = append(servers, newServer())
		listeners = append(listeners, ln)
	}
	if c.Listen.HTTPSPort != 0 {
		certFile, keyFile := c.Listen.TLSCert, c.Listen.TLSKey
		if certFile == "auto" {
			certFile, keyFile, err = ensureSelfSigned(c.DataDir)
			if err != nil {
				return fmt.Errorf("self-signed certificate: %w", err)
			}
		}
		cl := &certLoader{cert: certFile, key: keyFile}
		if _, err := cl.load(); err != nil {
			return fmt.Errorf("load TLS certificate: %w", err)
		}
		ln, err := net.Listen("tcp", net.JoinHostPort(c.Listen.Address, strconv.Itoa(c.Listen.HTTPSPort)))
		if err != nil {
			return fmt.Errorf("listen https: %w", err)
		}
		srv := newServer()
		srv.TLSConfig = &tls.Config{
			MinVersion:     tls.VersionTLS12,
			GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return cl.load() },
			NextProtos:     []string{"h2", "http/1.1"},
		}
		servers = append(servers, srv)
		listeners = append(listeners, tls.NewListener(ln, srv.TLSConfig))
	}

	errc := make(chan error, len(servers))
	for i, srv := range servers {
		log.Info("listening", "addr", listeners[i].Addr().String(), "tls", srv.TLSConfig != nil, "version", version)
		go func(srv *http.Server, ln net.Listener) {
			if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
				errc <- err
			}
		}(srv, listeners[i])
	}

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)
	watch := time.NewTicker(2 * time.Second)
	defer watch.Stop()
	stamp := fileStamp(path)
	// With "all shared folders", pick up folders created or removed in DSM.
	var rescan <-chan time.Time
	if c.AutoShares {
		t := time.NewTicker(30 * time.Second)
		defer t.Stop()
		rescan = t.C
	}
	reload := false
loop:
	for {
		select {
		case s := <-sig:
			if s == syscall.SIGHUP {
				if reloadable(log, path, c) {
					reload = true
					break loop
				}
				continue
			}
			log.Info("shutting down", "signal", s.String())
			break loop
		case <-watch.C:
			// The settings app (and manual edits) change the file; apply it.
			if st := fileStamp(path); st != stamp {
				stamp = st
				if reloadable(log, path, c) {
					reload = true
					break loop
				}
			}
		case <-rescan:
			if n, err := config.Load(path); err == nil && !sameShares(n, c) && reloadable(log, path, c) {
				log.Info("shared folders changed")
				reload = true
				break loop
			}
		case err := <-errc:
			return err
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	for _, srv := range servers {
		_ = srv.Shutdown(ctx)
	}
	if reload {
		log.Info("configuration changed, restarting")
		return errReload
	}
	return nil
}

// sameShares reports whether two configurations publish the same folders.
func sameShares(a, b *config.Config) bool {
	if len(a.Shares) != len(b.Shares) {
		return false
	}
	for i := range a.Shares {
		if a.Shares[i].Name != b.Shares[i].Name || a.Shares[i].Path != b.Shares[i].Path {
			return false
		}
	}
	return true
}

// errReload asks main to re-execute the binary with the new configuration.
var errReload = errors.New("reload")

// fileStamp identifies a version of a file by mtime and size.
func fileStamp(path string) string {
	fi, err := os.Stat(path)
	if err != nil {
		return ""
	}
	return fmt.Sprintf("%d/%d", fi.ModTime().UnixNano(), fi.Size())
}

// reloadable reports whether the configuration at path is valid and can be
// applied: shares exist and any new ports can be bound.
func reloadable(log *slog.Logger, path string, cur *config.Config) bool {
	c, err := config.Load(path)
	if err != nil {
		log.Error("configuration not applied", "err", err)
		return false
	}
	for _, s := range c.Shares {
		if fi, err := os.Stat(s.Path); err != nil || !fi.IsDir() {
			log.Error("configuration not applied", "err", fmt.Sprintf("share %q: %s is not an accessible directory", s.Name, s.Path))
			return false
		}
	}
	busy := map[int]bool{cur.Listen.HTTPPort: true, cur.Listen.HTTPSPort: true}
	for _, port := range []int{c.Listen.HTTPPort, c.Listen.HTTPSPort} {
		if port == 0 || (busy[port] && c.Listen.Address == cur.Listen.Address) {
			continue
		}
		ln, err := net.Listen("tcp", net.JoinHostPort(c.Listen.Address, strconv.Itoa(port)))
		if err != nil {
			log.Error("configuration not applied", "err", fmt.Sprintf("port %d: %v", port, err))
			return false
		}
		ln.Close()
	}
	return true
}

// reexec replaces the process with a fresh copy of itself (same PID, so the
// package's start/stop script keeps tracking it).
func reexec() error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	return syscall.Exec(exe, os.Args, os.Environ())
}

// certLoader reloads the certificate when the files change (e.g. after renewal).
type certLoader struct {
	cert, key string
	mu        sync.Mutex
	cached    *tls.Certificate
	mtime     time.Time
	checked   time.Time
}

func (c *certLoader) load() (*tls.Certificate, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.cached != nil && time.Since(c.checked) < time.Minute {
		return c.cached, nil
	}
	c.checked = time.Now()
	fi, err := os.Stat(c.cert)
	if err != nil {
		if c.cached != nil {
			return c.cached, nil
		}
		return nil, err
	}
	if c.cached != nil && fi.ModTime().Equal(c.mtime) {
		return c.cached, nil
	}
	cert, err := tls.LoadX509KeyPair(c.cert, c.key)
	if err != nil {
		if c.cached != nil {
			return c.cached, nil
		}
		return nil, err
	}
	c.cached, c.mtime = &cert, fi.ModTime()
	return c.cached, nil
}

// ensureSelfSigned creates (once) a self-signed certificate in dir.
func ensureSelfSigned(dir string) (string, string, error) {
	certFile := filepath.Join(dir, "selfsigned.crt")
	keyFile := filepath.Join(dir, "selfsigned.key")
	if _, err := os.Stat(certFile); err == nil {
		if _, err := os.Stat(keyFile); err == nil {
			return certFile, keyFile, nil
		}
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", "", err
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return "", "", err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return "", "", err
	}
	host, _ := os.Hostname()
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: host, Organization: []string{"WebDAV Turbo self-signed"}},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().AddDate(10, 0, 0),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              []string{host, "localhost"},
	}
	if addrs, err := net.InterfaceAddrs(); err == nil {
		for _, a := range addrs {
			if ipn, ok := a.(*net.IPNet); ok {
				tmpl.IPAddresses = append(tmpl.IPAddresses, ipn.IP)
			}
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return "", "", err
	}
	kb, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return "", "", err
	}
	if err := os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kb}), 0o600); err != nil {
		return "", "", err
	}
	if err := os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644); err != nil {
		return "", "", err
	}
	return certFile, keyFile, nil
}
