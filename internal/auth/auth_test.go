package auth

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/alirz1/webdavturbo/internal/config"
)

func TestCacheAndDSM(t *testing.T) {
	var logins, logouts atomic.Int32
	var dsmGets atomic.Int32
	dsm := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			dsmGets.Add(1) // passwords belong in a POST body when DSM accepts it
		}
		r.ParseForm()
		if r.Method != http.MethodPost || r.URL.Query().Get("passwd") != "" {
			t.Error("password must be sent in the POST body")
		}
		switch r.PostForm.Get("method") {
		case "login":
			logins.Add(1)
			switch r.PostForm.Get("account") + ":" + r.PostForm.Get("passwd") {
			case "dana:pw":
				w.Write([]byte(`{"success":true,"data":{"sid":"abc"}}`))
			case "otp:pw":
				w.Write([]byte(`{"success":false,"error":{"code":403}}`))
			default:
				w.Write([]byte(`{"success":false,"error":{"code":400}}`))
			}
		case "logout":
			if r.PostForm.Get("_sid") == "abc" {
				logouts.Add(1)
			}
			w.Write([]byte(`{"success":true}`))
		}
	}))
	defer dsm.Close()
	h, _ := HashPassword("local-pass")
	c := &config.Config{Users: []config.User{{Name: "dana", PasswordHash: h}}}
	c.Auth.DSM = true
	c.Auth.DSMURL = dsm.URL
	c.Auth.DSMSession = "WebDAV Turbo"
	c.Auth.CacheTTL = config.Duration(time.Minute)
	c.Auth.MaxFailures = 3
	c.Auth.LockoutDuration = config.Duration(time.Minute)
	a := New(c, nil)
	ctx := context.Background()
	if p, err := a.Authenticate(ctx, "dana", "local-pass", "1.2.3.4"); err != nil || p.Source != "local" {
		t.Fatalf("local: %v %v", p, err)
	}
	for i := 0; i < 3; i++ {
		if p, err := a.Authenticate(ctx, "dana", "pw", "1.2.3.4"); err != nil || p.Source != "dsm" {
			t.Fatalf("dsm: %v %v", p, err)
		}
	}
	if logins.Load() != 1 || logouts.Load() != 1 {
		t.Fatalf("cache: logins=%d logouts=%d", logins.Load(), logouts.Load())
	}
	if _, err := a.Authenticate(ctx, "otp", "pw", "5.6.7.8"); !errors.Is(err, ErrTwoFactor) {
		t.Fatalf("2fa: %v", err)
	}
	// A fresh authenticator (empty cache): failures from one IP lock it out.
	a = New(c, nil)
	for i := 0; i < 3; i++ {
		a.Authenticate(ctx, "eve", "x", "9.9.9.9")
	}
	if _, err := a.Authenticate(ctx, "dana", "pw", "9.9.9.9"); err != ErrLockedOut {
		t.Fatalf("ip lockout: %v", err)
	}
}

func TestGroups(t *testing.T) {
	g := NewGroupResolver(time.Minute)
	calls := 0
	g.SetLookup(func(n string) ([]string, error) { calls++; return []string{"administrators"}, nil })
	if !g.InGroup("ali", "administrators") || g.InGroup("ali", "users") || calls != 1 {
		t.Fatal("group lookup/cache")
	}
	if g.InGroup("", "administrators") {
		t.Fatal("empty user in group")
	}
}

func TestDSMRedirectAndErrors(t *testing.T) {
	// "HTTPS" DSM that answers; the HTTP one only redirects to it, like DSM's
	// "redirect HTTP to HTTPS" setting.
	tlsDSM := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		if r.PostForm.Get("method") == "logout" {
			w.Write([]byte(`{"success":true}`))
			return
		}
		switch r.PostForm.Get("passwd") {
		case "good":
			w.Write([]byte(`{"success":true,"data":{"sid":"s"}}`))
		default:
			w.Write([]byte(`{"success":false,"error":{"code":402}}`))
		}
	}))
	defer tlsDSM.Close()
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, tlsDSM.URL+r.URL.Path, http.StatusMovedPermanently)
	}))
	defer plain.Close()
	v := NewDSMVerifier(plain.URL, "WebDAV Turbo")
	if err := v.Verify(context.Background(), "ali", "good"); err != nil {
		t.Fatalf("redirected login: %v", err)
	}
	err := v.Verify(context.Background(), "ali", "bad")
	var de *DSMError
	if !errors.As(err, &de) || de.Code != 402 || !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), "permission denied") {
		t.Fatalf("error mapping: %v", err)
	}
	// Unreachable DSM is not a wrong password and does not lock accounts out.
	c := &config.Config{}
	c.Auth.DSM = true
	c.Auth.DSMURL = "http://127.0.0.1:1"
	c.Auth.MaxFailures = 1
	c.Auth.LockoutDuration = config.Duration(time.Minute)
	c.Auth.CacheTTL = config.Duration(time.Minute)
	a := New(c, nil)
	a.SetDSMVerifier(&DSMVerifier{BaseURL: "http://127.0.0.1:1", Client: &http.Client{Timeout: time.Second}})
	for i := 0; i < 3; i++ {
		if _, err := a.Authenticate(context.Background(), "ali", "x", "1.1.1.1"); !errors.Is(err, ErrUnavailable) {
			t.Fatalf("want ErrUnavailable, got %v", err)
		}
	}
}

func TestDSMRejectsPost(t *testing.T) {
	var posts, gets atomic.Int32
	dsm := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			posts.Add(1)
			http.Error(w, "nope", http.StatusMethodNotAllowed)
			return
		}
		gets.Add(1)
		q := r.URL.Query()
		if q.Get("method") == "login" && q.Get("account") == "ali" && q.Get("passwd") == "p&ss word" {
			w.Write([]byte(`{"success":true,"data":{"sid":"x"}}`))
			return
		}
		w.Write([]byte(`{"success":true}`))
	}))
	defer dsm.Close()
	v := NewDSMVerifier(dsm.URL, "WebDAV Turbo")
	for i := 0; i < 2; i++ {
		if err := v.Verify(context.Background(), "ali", "p&ss word"); err != nil {
			t.Fatalf("GET fallback: %v", err)
		}
	}
	if posts.Load() != 1 {
		t.Fatalf("POST should be tried once, then remembered: %d", posts.Load())
	}
}

// Web Station (or another site) on the configured port answers with HTML;
// the DSM port from synoinfo.conf (admin_port) must be used instead.
func TestDSMSkipsWebStation(t *testing.T) {
	web := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			http.Error(w, "<html>405</html>", http.StatusMethodNotAllowed)
			return
		}
		w.Write([]byte("<!DOCTYPE html><html>Web Station</html>"))
	}))
	defer web.Close()
	var dsmGets atomic.Int32
	dsm := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			dsmGets.Add(1) // passwords belong in a POST body when DSM accepts it
		}
		r.ParseForm()
		if r.Form.Get("method") == "login" && r.Form.Get("passwd") != "right" {
			w.Write([]byte(`{"success":false,"error":{"code":400}}`))
			return
		}
		w.Write([]byte(`{"success":true,"data":{"sid":"x"}}`))
	}))
	defer dsm.Close()
	port := dsm.URL[strings.LastIndex(dsm.URL, ":")+1:]
	info := filepath.Join(t.TempDir(), "synoinfo.conf")
	os.WriteFile(info, []byte("external_port_dsm_http=\"80\"\nadmin_port=\""+port+"\"\nsecure_admin_port=\"1\"\n"), 0o644)
	old := synoinfoPath
	synoinfoPath = info
	defer func() { synoinfoPath = old }()

	v := NewDSMVerifier(web.URL, "WebDAV Turbo")
	if err := v.Verify(context.Background(), "ali", "right"); err != nil {
		t.Fatalf("verify: %v", err)
	}
	if err := v.Verify(context.Background(), "ali", "wrong"); !errors.Is(err, ErrInvalid) {
		t.Fatalf("wrong password: %v", err)
	}
	if dsmGets.Load() != 0 {
		t.Fatalf("a 405 from Web Station switched DSM logins to GET (%d)", dsmGets.Load())
	}
	if hp, sp := synoinfoPorts(info); hp != port || sp != "1" {
		t.Fatalf("ports %s %s", hp, sp)
	}
}
