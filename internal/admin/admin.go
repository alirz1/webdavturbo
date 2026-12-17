// Package admin implements the WebDAV Turbo settings app. On DSM it runs as a CGI
// program below /webman/3rdparty/webdavturbo/, so it is reached through DSM's
// own web server and login, independent of WebDAV Turbo's ports. It edits the
// configuration file; the server notices the change and restarts itself.
package admin

import (
	"bufio"
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cgi"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/alirz1/webdavturbo/internal/auth"
	"github.com/alirz1/webdavturbo/internal/config"
)

//go:embed ui/*
var uiFS embed.FS

// Options configure the settings handler.
type Options struct {
	ConfigPath string
	Version    string
	// Authenticate returns the signed-in DSM user, or "" when nobody is signed in.
	Authenticate func(r *http.Request) (string, error)
	// IsAdmin reports whether a user may change settings.
	IsAdmin func(user string) bool
	// Folders lists candidate shared folders (default: /volume*/*).
	Folders func() []Folder
	// Principals lists DSM users and groups (default: /etc/passwd, /etc/group).
	Principals func() ([]string, []string)
	// HealthClient checks the running server (default: real HTTP).
	HealthClient *http.Client
}

// Folder is a candidate shared folder.
type Folder struct {
	Name       string `json:"name"`
	Path       string `json:"path"`
	Accessible bool   `json:"accessible"`
	Writable   bool   `json:"writable"`
}

type handler struct {
	o Options
}

// New returns the settings app handler.
func New(o Options) http.Handler {
	if o.IsAdmin == nil {
		o.IsAdmin = inAdministrators
	}
	if o.Folders == nil {
		o.Folders = volumeFolders
	}
	if o.Principals == nil {
		o.Principals = dsmPrincipals
	}
	if o.HealthClient == nil {
		o.HealthClient = &http.Client{
			Timeout:   3 * time.Second,
			Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}, // loopback, self-signed
		}
	}
	return &handler{o: o}
}

// ServeCGI runs the settings app as a CGI program (admin-cgi subcommand).
func ServeCGI(args []string, version string) error {
	fs := flag.NewFlagSet("admin-cgi", flag.ContinueOnError)
	cfg := fs.String("config", "webdavturbo.yaml", "configuration file")
	if err := fs.Parse(args); err != nil {
		return err
	}
	return cgi.Serve(New(Options{ConfigPath: *cfg, Version: version, Authenticate: dsmUser}))
}

func (h *handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	hd := w.Header()
	hd.Set("Cache-Control", "no-store")
	hd.Set("X-Content-Type-Options", "nosniff")
	hd.Set("Referrer-Policy", "same-origin")
	hd.Set("Content-Security-Policy", "default-src 'self'; style-src 'self'; script-src 'self'; img-src 'self' data:; frame-ancestors 'self'")

	q := r.URL.Query()
	if a := q.Get("asset"); a != "" {
		h.serveAsset(w, a)
		return
	}
	if q.Get("api") == "" {
		// The page itself is static and holds no settings; it signs in with
		// the DSM session token and then loads everything through the API.
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		h.serveAsset(w, "index.html")
		return
	}
	userName, err := h.o.Authenticate(r)
	if err != nil || userName == "" {
		var details []string
		if ae, ok := err.(*AuthError); ok {
			details = ae.Details
		}
		writeJSON(w, http.StatusUnauthorized, map[string]any{
			"error":   "WebDAV Turbo could not confirm your DSM sign-in. Sign in to DSM, then open WebDAV Turbo from the main menu.",
			"details": details,
		})
		return
	}
	if !h.o.IsAdmin(userName) {
		h.jsonOrPage(w, r, http.StatusForbidden, "Only members of the administrators group can change WebDAV Turbo settings.")
		return
	}
	switch api := q.Get("api"); api {
	case "state":
		h.serveState(w, r, userName)
	case "save":
		if !h.checkPost(w, r, userName) {
			return
		}
		h.serveSave(w, r)
	case "hash":
		if !h.checkPost(w, r, userName) {
			return
		}
		h.serveHash(w, r)
	default:
		http.NotFound(w, r)
	}
}

func (h *handler) jsonOrPage(w http.ResponseWriter, r *http.Request, code int, msg string) {
	if r.URL.Query().Get("api") != "" {
		writeJSON(w, code, map[string]any{"error": msg})
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(code)
	fmt.Fprintf(w, `<!DOCTYPE html><html><head><meta charset="utf-8"><title>WebDAV Turbo</title><link rel="stylesheet" href="?asset=app.css"></head><body><main class="notice"><h1>WebDAV Turbo</h1><p>%s</p></main></body></html>`, htmlEscape(msg))
}

var assetTypes = map[string]string{
	"index.html": "text/html; charset=utf-8",
	"app.js":     "text/javascript; charset=utf-8",
	"app.css":    "text/css; charset=utf-8",
	"icon.png":   "image/png",
}

func (h *handler) serveAsset(w http.ResponseWriter, name string) {
	ct, ok := assetTypes[name]
	if !ok {
		http.NotFound(w, nil)
		return
	}
	b, err := uiFS.ReadFile("ui/" + name)
	if err != nil {
		http.NotFound(w, nil)
		return
	}
	w.Header().Set("Content-Type", ct)
	w.Write(b)
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(true)
	enc.Encode(v)
}

// ---- CSRF ----

// csrfToken derives a per-user token from a secret kept next to the config.
func (h *handler) csrfToken(userName string) (string, error) {
	secret, err := h.secret()
	if err != nil {
		return "", err
	}
	m := hmac.New(sha256.New, secret)
	m.Write([]byte("csrf\x00" + strings.ToLower(userName)))
	return hex.EncodeToString(m.Sum(nil)), nil
}

func (h *handler) secret() ([]byte, error) {
	p := filepath.Join(filepath.Dir(h.o.ConfigPath), ".admin-secret")
	if b, err := os.ReadFile(p); err == nil && len(b) >= 32 {
		return b, nil
	}
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			return os.ReadFile(p)
		}
		return nil, err
	}
	defer f.Close()
	_, err = f.Write(b)
	return b, err
}

// checkPost enforces POST, a JSON body, the CSRF token and a same-origin request.
func (h *handler) checkPost(w http.ResponseWriter, r *http.Request, userName string) bool {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return false
	}
	if !strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
		writeJSON(w, http.StatusUnsupportedMediaType, map[string]any{"error": "JSON body required"})
		return false
	}
	want, err := h.csrfToken(userName)
	if err != nil || !hmac.Equal([]byte(r.Header.Get("X-WebDAVTurbo-CSRF")), []byte(want)) {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "session expired, reload the page"})
		return false
	}
	if o := r.Header.Get("Origin"); o != "" {
		if !sameHost(o, r.Host) {
			writeJSON(w, http.StatusForbidden, map[string]any{"error": "cross-origin request refused"})
			return false
		}
	}
	return true
}

func sameHost(origin, host string) bool {
	o := origin
	if i := strings.Index(o, "://"); i >= 0 {
		o = o[i+3:]
	}
	return strings.EqualFold(o, host)
}

// ---- state ----

const maskedHash = "(unchanged)"

// loadRaw reads the configuration file without defaults.
func (h *handler) loadRaw() (*config.Config, error) {
	b, err := os.ReadFile(h.o.ConfigPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return &config.Config{}, nil
		}
		return nil, err
	}
	return config.ParseRaw(b)
}

// toMap converts a configuration to its YAML key structure for the UI.
func toMap(c *config.Config) (map[string]any, error) {
	b, err := marshalConfig(c)
	if err != nil {
		return nil, err
	}
	m := map[string]any{}
	if err := yaml.Unmarshal(b, &m); err != nil {
		return nil, err
	}
	return m, nil
}

func (h *handler) serveState(w http.ResponseWriter, r *http.Request, userName string) {
	raw, err := h.loadRaw()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "cannot read configuration: " + err.Error()})
		return
	}
	for i := range raw.Users {
		if raw.Users[i].PasswordHash != "" {
			raw.Users[i].PasswordHash = maskedHash
		}
	}
	m, err := toMap(raw)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	eff, effErr := config.Load(h.o.ConfigPath)
	tok, err := h.csrfToken(userName)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	users, groups := h.o.Principals()
	resp := map[string]any{
		"user":       userName,
		"version":    h.o.Version,
		"config":     m,
		"csrf":       tok,
		"folders":    h.o.Folders(),
		"users":      users,
		"groups":     groups,
		"configPath": h.o.ConfigPath,
	}
	if effErr != nil {
		resp["configError"] = effErr.Error()
	} else {
		resp["status"] = h.status(r.Context(), eff)
		resp["defaults"] = map[string]any{"data_dir": eff.DataDir, "durability": eff.Durability.Mode}
	}
	writeJSON(w, http.StatusOK, resp)
}

// status probes the running server's health endpoint.
func (h *handler) status(ctx context.Context, c *config.Config) map[string]any {
	host := c.Listen.Address
	if host == "" || host == "0.0.0.0" || host == "::" {
		host = "127.0.0.1"
	}
	try := func(scheme string, port int) (map[string]any, bool) {
		if port == 0 {
			return nil, false
		}
		ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
		defer cancel()
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, fmt.Sprintf("%s://%s/.dav/health", scheme, net.JoinHostPort(host, strconv.Itoa(port))), nil)
		res, err := h.o.HealthClient.Do(req)
		if err != nil {
			return nil, false
		}
		defer res.Body.Close()
		var v map[string]any
		if json.NewDecoder(io.LimitReader(res.Body, 4096)).Decode(&v) != nil || res.StatusCode != http.StatusOK {
			return nil, false
		}
		return v, true
	}
	out := map[string]any{"running": false, "http_port": c.Listen.HTTPPort, "https_port": c.Listen.HTTPSPort}
	if v, ok := try("http", c.Listen.HTTPPort); ok {
		out["running"], out["version"], out["started"] = true, v["version"], v["started"]
	} else if v, ok := try("https", c.Listen.HTTPSPort); ok {
		out["running"], out["version"], out["started"] = true, v["version"], v["started"]
	}
	return out
}

// ---- save ----

type saveReq struct {
	Config map[string]any `json:"config"`
	// Passwords sets new app passwords by user name.
	Passwords map[string]string `json:"passwords"`
}

func (h *handler) serveSave(w http.ResponseWriter, r *http.Request) {
	var req saveReq
	dec := json.NewDecoder(io.LimitReader(r.Body, 1<<20))
	if err := dec.Decode(&req); err != nil || req.Config == nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "malformed request"})
		return
	}
	b, err := yaml.Marshal(req.Config)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	next, err := config.ParseRaw(b)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid settings: " + err.Error()})
		return
	}
	cur, err := h.loadRaw()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	// Keep existing password hashes unless a new password was given.
	old := map[string]string{}
	for _, u := range cur.Users {
		old[u.Name] = u.PasswordHash
	}
	for i := range next.Users {
		u := &next.Users[i]
		if pw, ok := req.Passwords[u.Name]; ok && pw != "" {
			if len(pw) < 8 {
				writeJSON(w, http.StatusBadRequest, map[string]any{"error": fmt.Sprintf("password for %s must be at least 8 characters", u.Name)})
				return
			}
			hash, err := auth.HashPassword(pw)
			if err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
				return
			}
			u.PasswordHash = hash
		} else if u.PasswordHash == maskedHash || u.PasswordHash == "" {
			u.PasswordHash = old[u.Name]
			if u.PasswordHash == "" {
				writeJSON(w, http.StatusBadRequest, map[string]any{"error": fmt.Sprintf("app password user %s needs a password", u.Name)})
				return
			}
		}
	}
	out, err := marshalConfig(next)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	eff, err := config.Parse(out)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": strings.TrimPrefix(err.Error(), "config: ")})
		return
	}
	if problems := checkApplicable(eff, cur); len(problems) > 0 {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": strings.Join(problems, "; ")})
		return
	}
	if err := writeConfig(h.o.ConfigPath, out); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "cannot save: " + err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// checkApplicable finds problems the server would refuse at reload: missing
// share folders and ports that are taken by another program.
func checkApplicable(c *config.Config, cur *config.Config) []string {
	var out []string
	for _, s := range c.Shares {
		fi, err := os.Stat(s.Path)
		if err != nil || !fi.IsDir() {
			out = append(out, fmt.Sprintf("shared folder %q: %s is not accessible to WebDAV Turbo (give sc-webdavturbo permission in Control Panel > Shared Folder)", s.Name, s.Path))
		}
	}
	inUse := map[int]bool{}
	for _, p := range []int{cur.Listen.HTTPPort, cur.Listen.HTTPSPort} {
		inUse[p] = true
	}
	if cur.Listen.HTTPPort == 0 && cur.Listen.HTTPSPort == 0 {
		inUse[5015] = true // default of an empty file
	}
	for _, p := range []int{c.Listen.HTTPPort, c.Listen.HTTPSPort} {
		if p == 0 || inUse[p] {
			continue
		}
		ln, err := net.Listen("tcp", net.JoinHostPort(c.Listen.Address, strconv.Itoa(p)))
		if err != nil {
			out = append(out, fmt.Sprintf("port %d is not available: %v", p, errors.Unwrap(err)))
			continue
		}
		ln.Close()
	}
	return out
}

func (h *handler) serveHash(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Password string `json:"password"`
	}
	if json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req) != nil || len(req.Password) < 8 {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "password must be at least 8 characters"})
		return
	}
	hash, err := auth.HashPassword(req.Password)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"hash": hash})
}

// ---- config file writing ----

// marshalConfig writes a configuration as YAML, leaving out unset values so
// defaults keep applying (an explicit empty checksums list is kept).
func marshalConfig(c *config.Config) ([]byte, error) {
	var n yaml.Node
	if err := n.Encode(c); err != nil {
		return nil, err
	}
	keep := map[string]bool{}
	if c.Checksums != nil {
		keep["checksums"] = true // explicit empty list turns checksums off
	}
	prune(&n, keep)
	var buf bytes.Buffer
	buf.WriteString("# WebDAV Turbo configuration, written by the settings app.\n# Every option: /var/packages/webdavturbo/target/share/webdavturbo.example.yaml\n\n")
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(&n); err != nil {
		return nil, err
	}
	enc.Close()
	return buf.Bytes(), nil
}

// prune removes mapping entries with zero values (null, 0, "", false, empty
// sequences and mappings) and reports whether n itself is now empty.
func prune(n *yaml.Node, keepEmpty map[string]bool) bool {
	switch n.Kind {
	case yaml.DocumentNode:
		for _, c := range n.Content {
			prune(c, keepEmpty)
		}
		return false
	case yaml.MappingNode:
		var kept []*yaml.Node
		for i := 0; i+1 < len(n.Content); i += 2 {
			k, v := n.Content[i], n.Content[i+1]
			if prune(v, nil) && !keepEmpty[k.Value] {
				continue
			}
			kept = append(kept, k, v)
		}
		n.Content = kept
		return len(kept) == 0
	case yaml.SequenceNode:
		for _, c := range n.Content {
			prune(c, nil)
		}
		if len(n.Content) == 0 {
			n.Style = yaml.FlowStyle
		}
		return len(n.Content) == 0
	case yaml.ScalarNode:
		switch n.Tag {
		case "!!null":
			return true
		case "!!int":
			return n.Value == "0"
		case "!!bool":
			return n.Value == "false"
		case "!!str":
			return n.Value == "" || n.Value == "0s" || n.Value == "0"
		}
	}
	return false
}

// writeConfig replaces the file atomically, keeps a backup, and keeps the
// owner of the existing file (the settings app may run as another user).
func writeConfig(path string, data []byte) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".webdavturbo.yaml.*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if fi, err := os.Stat(path); err == nil {
		if st, ok := fi.Sys().(*syscall.Stat_t); ok && os.Geteuid() == 0 {
			tmp.Chown(int(st.Uid), int(st.Gid))
		}
		if old, err := os.ReadFile(path); err == nil {
			os.WriteFile(path+".bak", old, 0o600)
		}
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// ---- DSM integration ----

var (
	dsmAuthenticate = "/usr/syno/synoman/webman/modules/authenticate.cgi"
	dsmLogin        = "/usr/syno/synoman/webman/login.cgi"
)

var synoTokenRe = regexp.MustCompile(`"SynoToken"\s*:\s*"([^"]+)"`)

// AuthError is returned when nobody could be confirmed as signed in. Details
// lists what was tried, for the settings page to show; it holds no secrets.
type AuthError struct{ Details []string }

func (e *AuthError) Error() string { return "not signed in to DSM" }

// dsmUser asks DSM who is signed in. DSM's web server passes the session
// cookie in the CGI environment; DSM 7's authenticate.cgi also wants the
// session's SynoToken (CSRF token). The page sends it in X-Syno-Token (read
// from the DSM desktop or /webman/login.cgi); otherwise we ask login.cgi.
func dsmUser(r *http.Request) (string, error) {
	var d []string
	note := func(f string, a ...any) { d = append(d, fmt.Sprintf(f, a...)) }
	note("running as uid %d gid %d", os.Getuid(), os.Getgid())
	var names []string
	for _, c := range r.Cookies() {
		names = append(names, c.Name)
	}
	note("cookies sent: %s", strings.Join(names, ", "))
	if _, err := os.Stat(dsmAuthenticate); err != nil {
		note("authenticate.cgi: %v", err)
		return "", &AuthError{d}
	}
	base := []string{}
	for _, kv := range os.Environ() {
		if !strings.HasPrefix(kv, "QUERY_STRING=") && !strings.HasPrefix(kv, "REQUEST_METHOD=") &&
			!strings.HasPrefix(kv, "HTTP_X_SYNO_TOKEN=") && !strings.HasPrefix(kv, "CONTENT_") {
			base = append(base, kv)
		}
	}
	exe := func(label, prog string, extra ...string) []byte {
		cmd := exec.Command(prog)
		cmd.Env = append(slices.Clone(base), extra...)
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		out, err := cmd.Output()
		msg := strings.TrimSpace(stderr.String())
		if len(msg) > 160 {
			msg = msg[:160]
		}
		if err != nil || len(bytes.TrimSpace(out)) == 0 {
			note("%s: exit=%v, %d bytes out, stderr=%q", label, err, len(out), msg)
		}
		return out
	}
	user := func(label, tok string) string {
		extra := []string{"REQUEST_METHOD=GET", "QUERY_STRING="}
		if tok != "" {
			extra = []string{"REQUEST_METHOD=GET", "QUERY_STRING=SynoToken=" + tok, "HTTP_X_SYNO_TOKEN=" + tok}
		}
		out := strings.TrimSpace(string(exe(label, dsmAuthenticate, extra...)))
		// authenticate.cgi prints the user name alone; anything else is an error page.
		if out != "" && !strings.ContainsAny(out, " \t\n<{:/") {
			return out
		}
		if out != "" {
			note("%s: unexpected output (%d bytes)", label, len(out))
		}
		return ""
	}

	if tok := r.Header.Get("X-Syno-Token"); tok != "" {
		if u := user("authenticate with page token", tok); u != "" {
			return u, nil
		}
	} else {
		note("page sent no SynoToken")
	}
	if tok := r.URL.Query().Get("SynoToken"); tok != "" {
		if u := user("authenticate with URL token", tok); u != "" {
			return u, nil
		}
	}
	if u := user("authenticate without token", ""); u != "" {
		return u, nil
	}
	out := exe("login.cgi", dsmLogin, "REQUEST_METHOD=GET", "QUERY_STRING=")
	if m := synoTokenRe.FindSubmatch(out); m != nil {
		if u := user("authenticate with login.cgi token", string(m[1])); u != "" {
			return u, nil
		}
	} else {
		note("login.cgi gave no SynoToken (%d bytes)", len(out))
	}
	return "", &AuthError{d}
}

// inAdministrators reports membership of the DSM administrators group.
func inAdministrators(name string) bool {
	u, err := user.Lookup(name)
	if err != nil {
		return false
	}
	g, err := user.LookupGroup("administrators")
	if err != nil {
		return false
	}
	ids, err := u.GroupIds()
	if err != nil {
		return false
	}
	return u.Gid == g.Gid || slices.Contains(ids, g.Gid)
}

// volumeFolders lists /volume*/<name> shared folders.
func volumeFolders() []Folder {
	var out []Folder
	for _, f := range config.SharedFolders() {
		out = append(out, Folder{Name: f.Name, Path: f.Path, Accessible: f.Readable, Writable: f.Writable})
	}
	return out
}

// dsmPrincipals lists local DSM users (uid >= 1024) and groups.
func dsmPrincipals() (users, groups []string) {
	users = readNames("/etc/passwd", func(f []string) bool {
		id, err := strconv.Atoi(f[2])
		return err == nil && id >= 1024 && id < 65534 && !strings.HasPrefix(f[0], "sc-")
	})
	groups = readNames("/etc/group", func(f []string) bool {
		id, err := strconv.ParseInt(f[2], 10, 64)
		if err != nil || strings.HasPrefix(f[0], "sc-") {
			return false
		}
		return f[0] == "administrators" || f[0] == "users" || (id >= 65536 && id < 4294967294) || (id >= 1000 && id < 65534)
	})
	return users, groups
}

func readNames(path string, keep func([]string) bool) []string {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	var out []string
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fields := strings.Split(sc.Text(), ":")
		if len(fields) >= 3 && fields[0] != "" && keep(fields) {
			out = append(out, fields[0])
		}
	}
	sort.Strings(out)
	return out
}

func htmlEscape(s string) string {
	r := strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;", "'", "&#39;")
	return r.Replace(s)
}
