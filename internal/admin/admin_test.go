package admin

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/alirz1/webdavturbo/internal/config"
)

type tenv struct {
	t    *testing.T
	srv  *httptest.Server
	path string
	dir  string
	user string
}

func newT(t *testing.T, cfg string) *tenv {
	dir := t.TempDir()
	share := filepath.Join(dir, "share")
	os.MkdirAll(share, 0o755)
	path := filepath.Join(dir, "webdavturbo.yaml")
	cfg = strings.ReplaceAll(cfg, "SHARE", share)
	if err := os.WriteFile(path, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	e := &tenv{t: t, path: path, dir: dir, user: "ali"}
	h := New(Options{
		ConfigPath:   path,
		Version:      "test",
		Authenticate: func(*http.Request) (string, error) { return e.user, nil },
		IsAdmin:      func(u string) bool { return u == "ali" },
		Folders:      func() []Folder { return []Folder{{Name: "share", Path: share, Accessible: true, Writable: true}} },
		Principals:   func() ([]string, []string) { return []string{"ali", "bob"}, []string{"administrators", "users"} },
	})
	e.srv = httptest.NewServer(h)
	t.Cleanup(e.srv.Close)
	return e
}

func (e *tenv) state() map[string]any {
	res, err := http.Get(e.srv.URL + "/?api=state")
	if err != nil {
		e.t.Fatal(err)
	}
	defer res.Body.Close()
	var m map[string]any
	json.NewDecoder(res.Body).Decode(&m)
	if res.StatusCode != 200 {
		e.t.Fatalf("state: %d %v", res.StatusCode, m)
	}
	return m
}

func (e *tenv) save(csrf string, body any) (int, map[string]any) {
	b, _ := json.Marshal(body)
	req, _ := http.NewRequest("POST", e.srv.URL+"/?api=save", bytes.NewReader(b))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-WebDAVTurbo-CSRF", csrf)
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer res.Body.Close()
	var m map[string]any
	json.NewDecoder(res.Body).Decode(&m)
	return res.StatusCode, m
}

const base = `
listen: {http_port: 0, https_port: 0}
shares:
  - name: s
    path: SHARE
    access: {rw: ["@administrators"]}
users:
  - name: phone
    password_hash: "$2a$10$abcdefghijklmnopqrstuuJfV2Gm3Q5o1d0w8n3Sg0yQm4b6q5i2W"
auth: {dsm: true}
`

func TestStateMasksHashesAndSaveKeepsThem(t *testing.T) {
	e := newT(t, base)
	st := e.state()
	cfg := st["config"].(map[string]any)
	users := cfg["users"].([]any)
	if users[0].(map[string]any)["password_hash"] != maskedHash {
		t.Fatalf("hash not masked: %v", users)
	}
	// change a share permission and add a user with a password
	shares := cfg["shares"].([]any)
	shares[0].(map[string]any)["access"] = map[string]any{"rw": []any{"ali"}, "ro": []any{"@users"}}
	cfg["users"] = append(users, map[string]any{"name": "laptop", "read_only": true})
	code, m := e.save(st["csrf"].(string), map[string]any{"config": cfg, "passwords": map[string]string{"laptop": "long enough"}})
	if code != 200 {
		t.Fatalf("save: %d %v", code, m)
	}
	c, err := config.Load(e.path)
	if err != nil {
		t.Fatal(err)
	}
	if c.Users[0].PasswordHash != "$2a$10$abcdefghijklmnopqrstuuJfV2Gm3Q5o1d0w8n3Sg0yQm4b6q5i2W" {
		t.Fatalf("existing hash lost: %q", c.Users[0].PasswordHash)
	}
	if !strings.HasPrefix(c.Users[1].PasswordHash, "$2") || !c.Users[1].ReadOnly {
		t.Fatalf("new user: %+v", c.Users[1])
	}
	if c.Shares[0].Access.RW[0] != "ali" || c.Shares[0].Access.RO[0] != "@users" {
		t.Fatalf("access: %+v", c.Shares[0].Access)
	}
	raw, _ := os.ReadFile(e.path)
	if strings.Contains(string(raw), "null") || strings.Contains(string(raw), "depth_infinity") {
		t.Fatalf("unset values should not be written:\n%s", raw)
	}
	if _, err := os.Stat(e.path + ".bak"); err != nil {
		t.Fatal("no backup written")
	}
}

func TestSaveRejectsInvalid(t *testing.T) {
	e := newT(t, base)
	st := e.state()
	cfg := st["config"].(map[string]any)
	cfg["listen"] = map[string]any{"http_port": 70000}
	code, m := e.save(st["csrf"].(string), map[string]any{"config": cfg})
	if code != 400 || !strings.Contains(m["error"].(string), "out of range") {
		t.Fatalf("want validation error, got %d %v", code, m)
	}
	cfg["listen"] = map[string]any{"http_port": 5015}
	cfg["bogus"] = 1
	code, _ = e.save(st["csrf"].(string), map[string]any{"config": cfg})
	if code != 400 {
		t.Fatalf("unknown key accepted: %d", code)
	}
	delete(cfg, "bogus")
	cfg["shares"].([]any)[0].(map[string]any)["path"] = "/does/not/exist"
	code, m = e.save(st["csrf"].(string), map[string]any{"config": cfg})
	if code != 400 || !strings.Contains(m["error"].(string), "not accessible") {
		t.Fatalf("missing folder accepted: %d %v", code, m)
	}
	raw, _ := os.ReadFile(e.path)
	if !strings.Contains(string(raw), "http_port: 0") {
		t.Fatal("file changed despite errors")
	}
}

func TestCSRFAndAccess(t *testing.T) {
	e := newT(t, base)
	st := e.state()
	code, _ := e.save("wrong", map[string]any{"config": st["config"]})
	if code != 403 {
		t.Fatalf("bad csrf: %d", code)
	}
	req, _ := http.NewRequest("POST", e.srv.URL+"/?api=save", strings.NewReader("config=x"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("X-WebDAVTurbo-CSRF", st["csrf"].(string))
	res, _ := http.DefaultClient.Do(req)
	if res.StatusCode != 415 {
		t.Fatalf("form post: %d", res.StatusCode)
	}
	e.user = "bob"
	res, _ = http.Get(e.srv.URL + "/?api=state")
	if res.StatusCode != 403 {
		t.Fatalf("non-admin: %d", res.StatusCode)
	}
	e.user = ""
	res, _ = http.Get(e.srv.URL + "/?api=state")
	b, _ := io.ReadAll(res.Body)
	if res.StatusCode != 401 || !strings.Contains(string(b), "Sign in to DSM") || strings.Contains(string(b), "config") {
		t.Fatalf("anonymous: %d %s", res.StatusCode, b)
	}
	// the page shell is static and public; it holds no settings
	res, _ = http.Get(e.srv.URL + "/")
	b, _ = io.ReadAll(res.Body)
	if res.StatusCode != 200 || !strings.Contains(string(b), "app.js") {
		t.Fatalf("shell: %d", res.StatusCode)
	}
	// assets are public and carry a strict CSP
	res, _ = http.Get(e.srv.URL + "/?asset=app.js")
	if res.StatusCode != 200 || !strings.Contains(res.Header.Get("Content-Security-Policy"), "script-src 'self'") {
		t.Fatalf("asset: %d %v", res.StatusCode, res.Header)
	}
}

func TestPrune(t *testing.T) {
	c, _ := config.ParseRaw([]byte("checksums: []\nshares: [{name: a, path: /x}]\n"))
	out, err := marshalConfig(c)
	if err != nil {
		t.Fatal(err)
	}
	s := string(out)
	if !strings.Contains(s, "checksums: []") || strings.Contains(s, "listen") || strings.Contains(s, "read_only") {
		t.Fatalf("prune:\n%s", s)
	}
	c, _ = config.ParseRaw([]byte("shares: [{name: a, path: /x}]\n"))
	out, _ = marshalConfig(c)
	if strings.Contains(string(out), "checksums") {
		t.Fatalf("unset checksums must stay unset:\n%s", out)
	}
}

func TestSaveAllSharedFolders(t *testing.T) {
	vols := t.TempDir()
	os.MkdirAll(filepath.Join(vols, "volume1", "photo"), 0o755)
	os.MkdirAll(filepath.Join(vols, "volume1", "music"), 0o755)
	old := config.VolumeGlob
	config.VolumeGlob = filepath.Join(vols, "volume[0-9]*")
	defer func() { config.VolumeGlob = old }()

	e := newT(t, base)
	st := e.state()
	cfg := st["config"].(map[string]any)
	cfg["shares"] = []any{map[string]any{"name": "", "path": "", "access": map[string]any{"rw": []any{"@administrators"}}}}
	code, m := e.save(st["csrf"].(string), map[string]any{"config": cfg})
	if code != 200 {
		t.Fatalf("save: %d %v", code, m)
	}
	raw, _ := os.ReadFile(e.path)
	c, err := config.Load(e.path)
	if err != nil {
		t.Fatalf("%v\n%s", err, raw)
	}
	if len(c.Shares) != 2 || c.Shares[0].Name != "music" || c.Shares[1].Name != "photo" || !c.AutoShares {
		t.Fatalf("shares: %+v\n%s", c.Shares, raw)
	}
	// the saved file keeps the single "all folders" entry, not the expansion
	st = e.state()
	if n := len(st["config"].(map[string]any)["shares"].([]any)); n != 1 {
		t.Fatalf("raw shares: %d\n%s", n, raw)
	}
}
