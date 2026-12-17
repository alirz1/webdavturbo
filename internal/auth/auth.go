// Package auth verifies credentials against local app passwords and, optionally, DSM accounts.
package auth

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/user"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/bcrypt"

	"github.com/alirz1/webdavturbo/internal/config"
)

// Errors returned by Authenticate.
var (
	ErrInvalid   = errors.New("invalid credentials")
	ErrLockedOut = errors.New("too many failed attempts")
	ErrTwoFactor = errors.New("account requires two-factor authentication; use an app password")
	// ErrUnavailable means DSM could not be asked (not a wrong password).
	ErrUnavailable = errors.New("cannot reach DSM to check the password")
)

// Principal is an authenticated identity.
type Principal struct {
	Name      string
	Source    string // "local", "dsm" or "anonymous"
	ReadOnly  bool
	Shares    []string // non-empty: restricted to these shares
	RateLimit *config.RateLimit
}

// Anonymous is the identity used for unauthenticated read-only access.
var Anonymous = &Principal{Name: "", Source: "anonymous", ReadOnly: true}

// IsAnonymous reports whether p is the anonymous principal.
func (p *Principal) IsAnonymous() bool { return p == nil || p.Source == "anonymous" }

// Verifier checks a DSM account password.
type Verifier interface {
	Verify(ctx context.Context, user, pass string) error
}

// Authenticator verifies credentials with caching and lockout.
type Authenticator struct {
	users    map[string]config.User
	dsm      Verifier
	ttl      time.Duration
	stale    time.Duration // after ttl, an entry is still served while it is re-checked
	maxFail  int
	lockout  time.Duration
	secret   []byte
	now      func() time.Time
	mu       sync.Mutex
	cache    map[[32]byte]cacheEntry
	failures map[string]*failure
	groups   *GroupResolver
	inflight map[[32]byte]*flight
	// Log, when set, receives slow and background verification results.
	Log func(msg string, args ...any)
}

type cacheEntry struct {
	p       *Principal
	expires time.Time // fresh until
	stale   time.Time // usable (with a background re-check) until
}

// flight is one password verification that concurrent requests share.
type flight struct {
	done chan struct{}
	p    *Principal
	err  error
}

// verifyTimeout bounds one verification. It is detached from the request, so a
// client that gives up and retries joins the check already under way instead
// of starting (and abandoning) another DSM login.
const verifyTimeout = 30 * time.Second

// slowVerify is logged: DSM logins normally take well under a second.
const slowVerify = time.Second

type failure struct {
	count int
	first time.Time
	until time.Time
}

const maxCacheEntries = 10000

// New builds an Authenticator from configuration.
func New(c *config.Config, groups *GroupResolver) *Authenticator {
	a := &Authenticator{
		users:    map[string]config.User{},
		ttl:      c.Auth.CacheTTL.D(),
		stale:    c.Auth.StaleTTL.D(),
		maxFail:  c.Auth.MaxFailures,
		lockout:  c.Auth.LockoutDuration.D(),
		secret:   make([]byte, 32),
		now:      time.Now,
		cache:    map[[32]byte]cacheEntry{},
		failures: map[string]*failure{},
		groups:   groups,
		inflight: map[[32]byte]*flight{},
	}
	if _, err := rand.Read(a.secret); err != nil {
		panic(err)
	}
	for _, u := range c.Users {
		a.users[u.Name] = u
	}
	if c.Auth.DSM {
		a.dsm = NewDSMVerifier(c.Auth.DSMURL, c.Auth.DSMSession)
	}
	return a
}

// SetDSMVerifier replaces the DSM verifier (used in tests).
func (a *Authenticator) SetDSMVerifier(v Verifier) { a.dsm = v }

func (a *Authenticator) cacheKey(user, pass string) [32]byte {
	m := hmac.New(sha256.New, a.secret)
	io.WriteString(m, user)
	m.Write([]byte{0})
	io.WriteString(m, pass)
	var k [32]byte
	copy(k[:], m.Sum(nil))
	return k
}

// Authenticate verifies user/pass. remote identifies the client (IP) for lockout.
//
// A verified credential is served from memory for CacheTTL. After that it is
// still accepted for StaleTTL while it is re-checked in the background, so the
// first request after an idle period does not wait for a DSM login (which can
// take seconds and made clients look stuck). Concurrent requests with the same
// credential share one verification.
func (a *Authenticator) Authenticate(ctx context.Context, user, pass, remote string) (*Principal, error) {
	if user == "" || pass == "" || len(user) > 256 || len(pass) > 1024 {
		return nil, ErrInvalid
	}
	now := a.now()
	k := a.cacheKey(user, pass)
	a.mu.Lock()
	if e, ok := a.cache[k]; ok {
		if now.Before(e.expires) {
			a.mu.Unlock()
			return e.p, nil
		}
		if now.Before(e.stale) {
			if a.inflight[k] == nil {
				a.startLocked(k, user, pass, remote, now, true)
			}
			a.mu.Unlock()
			return e.p, nil
		}
	}
	if a.lockedLocked(user, remote, now) {
		a.mu.Unlock()
		return nil, ErrLockedOut
	}
	f := a.inflight[k]
	if f == nil {
		f = a.startLocked(k, user, pass, remote, now, false)
	}
	a.mu.Unlock()

	select {
	case <-f.done:
		return f.p, f.err
	case <-ctx.Done():
		return nil, fmt.Errorf("%w: %v", ErrUnavailable, ctx.Err())
	}
}

// startLocked starts verifying a credential; a.mu must be held.
func (a *Authenticator) startLocked(k [32]byte, user, pass, remote string, now time.Time, background bool) *flight {
	f := &flight{done: make(chan struct{})}
	a.inflight[k] = f
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), verifyTimeout)
		defer cancel()
		start := time.Now()
		p, err := a.verify(ctx, user, pass)
		if d := time.Since(start); d > slowVerify && a.Log != nil {
			a.Log("slow password check", "user", user, "dur", d.Round(time.Millisecond), "background", background, "err", err)
		}
		a.finish(k, f, user, remote, now, background, p, err)
	}()
	return f
}

func (a *Authenticator) finish(k [32]byte, f *flight, user, remote string, now time.Time, background bool, p *Principal, err error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	delete(a.inflight, k)
	f.p, f.err = p, err
	defer close(f.done)
	if err != nil {
		if errors.Is(err, ErrUnavailable) {
			return // keep a stale entry: DSM may be busy or restarting
		}
		delete(a.cache, k) // password changed or account disabled
		if !background {
			a.failLocked("u:"+user, now)
			a.failLocked("ip:"+remote, now)
		} else if a.Log != nil {
			a.Log("cached credential no longer valid", "user", user, "err", err)
		}
		return
	}
	delete(a.failures, "u:"+user)
	if len(a.cache) >= maxCacheEntries {
		for ck, e := range a.cache {
			if now.After(e.stale) && now.After(e.expires) {
				delete(a.cache, ck)
			}
		}
		if len(a.cache) >= maxCacheEntries {
			clear(a.cache)
		}
	}
	at := a.now()
	a.cache[k] = cacheEntry{p: p, expires: at.Add(a.ttl), stale: at.Add(a.ttl + a.stale)}
}

func (a *Authenticator) verify(ctx context.Context, name, pass string) (*Principal, error) {
	if u, ok := a.users[name]; ok {
		if bcrypt.CompareHashAndPassword([]byte(u.PasswordHash), []byte(pass)) == nil {
			return &Principal{Name: name, Source: "local", ReadOnly: u.ReadOnly, Shares: u.Shares, RateLimit: u.RateLimit}, nil
		}
	}
	if a.dsm != nil {
		if err := a.dsm.Verify(ctx, name, pass); err != nil {
			return nil, err
		}
		return &Principal{Name: name, Source: "dsm"}, nil
	}
	return nil, ErrInvalid
}

func (a *Authenticator) lockedLocked(user, remote string, now time.Time) bool {
	for _, k := range []string{"u:" + user, "ip:" + remote} {
		if f, ok := a.failures[k]; ok && now.Before(f.until) {
			return true
		}
	}
	return false
}

func (a *Authenticator) failLocked(k string, now time.Time) {
	f, ok := a.failures[k]
	if !ok || now.Sub(f.first) > a.lockout {
		f = &failure{first: now}
		a.failures[k] = f
	}
	f.count++
	if f.count >= a.maxFail {
		f.until = now.Add(a.lockout)
	}
	if len(a.failures) > 100000 { // bound memory under attack
		for fk, ff := range a.failures {
			if now.After(ff.until) && now.Sub(ff.first) > a.lockout {
				delete(a.failures, fk)
			}
		}
	}
}

// HashPassword returns a bcrypt hash suitable for the config file.
func HashPassword(pass string) (string, error) {
	h, err := bcrypt.GenerateFromPassword([]byte(pass), bcrypt.DefaultCost)
	return string(h), err
}

// DSMVerifier checks DSM passwords through the local SYNO.API.Auth web API.
// It follows DSM's HTTP-to-HTTPS redirect and falls back to the DSM ports in
// /etc/synoinfo.conf, remembering the address that worked.
type DSMVerifier struct {
	BaseURL string
	Session string
	Client  *http.Client

	mu     sync.Mutex
	good   string // base URL that answered last
	useGet bool   // DSM refused POST
}

// NewDSMVerifier returns a verifier for the DSM web server at baseURL.
func NewDSMVerifier(baseURL, session string) *DSMVerifier {
	return &DSMVerifier{
		BaseURL: strings.TrimRight(baseURL, "/"),
		Session: session,
		Client: &http.Client{
			Timeout: 15 * time.Second,
			// The DSM web server on loopback uses DSM's own (often self-signed)
			// certificate; only loopback addresses are contacted.
			Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}},
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}
}

type dsmResp struct {
	Success bool `json:"success"`
	Data    struct {
		SID string `json:"sid"`
	} `json:"data"`
	Error struct {
		Code int `json:"code"`
	} `json:"error"`
}

// dsmCodes explains SYNO.API.Auth error codes.
var dsmCodes = map[int]string{
	400: "wrong user name or password",
	401: "account disabled",
	402: "permission denied (the account may not sign in to DSM)",
	403: "2-step verification required",
	404: "2-step verification failed",
	406: "2-step verification enforced",
	407: "IP address blocked by DSM auto-block",
	408: "password expired",
	409: "password expired and must be changed",
	410: "password must be changed",
}

// DSMError carries a SYNO.API.Auth error code.
type DSMError struct{ Code int }

func (e *DSMError) Error() string {
	if m, ok := dsmCodes[e.Code]; ok {
		return fmt.Sprintf("DSM refused the login: %s (code %d)", m, e.Code)
	}
	return fmt.Sprintf("DSM refused the login (code %d)", e.Code)
}

func (e *DSMError) Is(target error) bool {
	switch e.Code {
	case 403, 404, 406:
		return target == ErrTwoFactor
	}
	return target == ErrInvalid
}

// Verify logs in and immediately logs out again.
func (d *DSMVerifier) Verify(ctx context.Context, user, pass string) error {
	form := url.Values{
		"api":     {"SYNO.API.Auth"},
		"version": {"6"},
		"method":  {"login"},
		"account": {user},
		"passwd":  {pass},
		"session": {d.Session},
		"format":  {"sid"},
	}
	r, base, err := d.post(ctx, form)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrUnavailable, err)
	}
	if !r.Success {
		return &DSMError{Code: r.Error.Code}
	}
	if r.Data.SID != "" {
		lo := url.Values{
			"api":     {"SYNO.API.Auth"},
			"version": {"6"},
			"method":  {"logout"},
			"session": {d.Session},
			"_sid":    {r.Data.SID},
		}
		_, _ = d.postTo(ctx, base, lo)
	}
	return nil
}

// candidates lists base URLs to try: the last one that worked, the configured
// one, then DSM's own ports on loopback.
func (d *DSMVerifier) candidates() []string {
	d.mu.Lock()
	good := d.good
	d.mu.Unlock()
	out := []string{}
	add := func(u string) {
		if u != "" && !slices.Contains(out, u) {
			out = append(out, u)
		}
	}
	add(good)
	add(d.BaseURL)
	httpPort, httpsPort := synoinfoPorts(synoinfoPath)
	add("http://127.0.0.1:" + httpPort)
	add("https://127.0.0.1:" + httpsPort)
	add("http://127.0.0.1:5000")
	add("https://127.0.0.1:5001")
	return out
}

var synoinfoPath = "/etc/synoinfo.conf"

// synoinfoPorts reads the ports DSM's web interface listens on (Control
// Panel > Login Portal), defaulting to 5000 and 5001. The external_port_dsm_*
// keys are router port-forwarding settings, not local ports.
func synoinfoPorts(path string) (string, string) {
	hp, sp := "5000", "5001"
	b, err := os.ReadFile(path)
	if err != nil {
		return hp, sp
	}
	for _, line := range strings.Split(string(b), "\n") {
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		v = strings.Trim(strings.TrimSpace(v), `"`)
		if _, err := strconv.Atoi(v); err != nil {
			continue
		}
		switch strings.TrimSpace(k) {
		case "admin_port":
			hp = v
		case "secure_admin_port":
			sp = v
		}
	}
	return hp, sp
}

func (d *DSMVerifier) post(ctx context.Context, form url.Values) (*dsmResp, string, error) {
	var errs []string
	for _, base := range d.candidates() {
		r, err := d.postTo(ctx, base, form)
		var rd *redirectError
		if errors.As(err, &rd) {
			if nb := loopbackBase(rd.location); nb != "" && nb != base {
				r, err = d.postTo(ctx, nb, form)
				base = nb
			}
		}
		if err == nil {
			d.mu.Lock()
			d.good = base
			d.mu.Unlock()
			return r, base, nil
		}
		if ctx.Err() != nil {
			return nil, "", ctx.Err()
		}
		errs = append(errs, base+": "+err.Error())
	}
	return nil, "", errors.New(strings.Join(errs, "; "))
}

type redirectError struct{ location string }

func (e *redirectError) Error() string { return "redirected to " + e.location }

// loopbackBase returns scheme://host:port of a redirect target on loopback.
func loopbackBase(loc string) string {
	u, err := url.Parse(loc)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") {
		return ""
	}
	host := u.Hostname()
	if ip := net.ParseIP(host); host != "localhost" && (ip == nil || !ip.IsLoopback()) {
		// DSM redirects to the name it was asked for; keep loopback, change scheme/port.
		host = "127.0.0.1"
	}
	port := u.Port()
	if port == "" {
		port = map[string]string{"http": "80", "https": "443"}[u.Scheme]
	}
	return u.Scheme + "://" + net.JoinHostPort(host, port)
}

func (d *DSMVerifier) postTo(ctx context.Context, base string, form url.Values) (*dsmResp, error) {
	d.mu.Lock()
	useGet := d.useGet
	d.mu.Unlock()
	if !useGet {
		r, err := d.call(ctx, http.MethodPost, base, form)
		var se *statusError
		if !errors.As(err, &se) || (se.code != http.StatusMethodNotAllowed && se.code != http.StatusNotImplemented) {
			return r, err
		}
	}
	// Some DSM versions refuse POST on the web API: use GET (loopback only),
	// and remember that only once a DSM API has answered it.
	r, err := d.call(ctx, http.MethodGet, base, form)
	var se *statusError
	if errors.As(err, &se) {
		// Older DSM releases serve the login API at auth.cgi.
		if r2, err2 := d.callPath(ctx, http.MethodGet, base, "/webapi/auth.cgi", form); err2 == nil {
			r, err = r2, nil
		}
	}
	if err == nil && !useGet {
		d.mu.Lock()
		d.useGet = true
		d.mu.Unlock()
	}
	return r, err
}

type statusError struct{ code int }

func (e *statusError) Error() string { return fmt.Sprintf("status %d", e.code) }

func (d *DSMVerifier) call(ctx context.Context, method, base string, form url.Values) (*dsmResp, error) {
	return d.callPath(ctx, method, base, "/webapi/entry.cgi", form)
}

func (d *DSMVerifier) callPath(ctx context.Context, method, base, path string, form url.Values) (*dsmResp, error) {
	var req *http.Request
	var err error
	if method == http.MethodPost {
		req, err = http.NewRequestWithContext(ctx, method, base+path, strings.NewReader(form.Encode()))
		if err == nil {
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
	} else {
		req, err = http.NewRequestWithContext(ctx, method, base+path+"?"+form.Encode(), nil)
	}
	if err != nil {
		return nil, err
	}
	resp, err := d.Client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		return nil, &redirectError{location: resp.Header.Get("Location")}
	}
	if resp.StatusCode != http.StatusOK {
		return nil, &statusError{resp.StatusCode}
	}
	var r dsmResp
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<16)).Decode(&r); err != nil {
		return nil, fmt.Errorf("not the DSM web API (answer is not JSON; this port may belong to Web Station or another web server)")
	}
	return &r, nil
}

// GroupResolver resolves group membership from the system group database
// (DSM keeps local users and groups in /etc/passwd and /etc/group).
type GroupResolver struct {
	ttl    time.Duration
	mu     sync.Mutex
	cache  map[string]groupEntry
	lookup func(name string) ([]string, error)
}

type groupEntry struct {
	groups  map[string]bool
	expires time.Time
}

// NewGroupResolver returns a resolver that caches results for ttl.
func NewGroupResolver(ttl time.Duration) *GroupResolver {
	return &GroupResolver{ttl: ttl, cache: map[string]groupEntry{}, lookup: systemGroups}
}

// SetLookup overrides the group lookup function (tests).
func (g *GroupResolver) SetLookup(f func(string) ([]string, error)) { g.lookup = f }

// InGroup reports whether user is a member of group.
func (g *GroupResolver) InGroup(name, group string) bool {
	if name == "" {
		return false
	}
	now := time.Now()
	g.mu.Lock()
	e, ok := g.cache[name]
	g.mu.Unlock()
	if !ok || now.After(e.expires) {
		list, err := g.lookup(name)
		e = groupEntry{groups: map[string]bool{}, expires: now.Add(g.ttl)}
		if err == nil {
			for _, x := range list {
				e.groups[x] = true
			}
		}
		g.mu.Lock()
		g.cache[name] = e
		g.mu.Unlock()
	}
	return e.groups[group]
}

func systemGroups(name string) ([]string, error) {
	u, err := user.Lookup(name)
	if err != nil {
		return nil, err
	}
	ids, err := u.GroupIds()
	if err != nil {
		return nil, err
	}
	var out []string
	for _, id := range ids {
		if g, err := user.LookupGroupId(id); err == nil {
			out = append(out, g.Name)
		}
	}
	return out, nil
}
