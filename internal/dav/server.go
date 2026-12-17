// Package dav implements the WebDAV Turbo WebDAV server.
package dav

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/klauspost/compress/gzip"
	"github.com/klauspost/compress/zstd"
	"golang.org/x/sys/unix"

	"github.com/alirz1/webdavturbo/internal/auth"
	"github.com/alirz1/webdavturbo/internal/config"
	"github.com/alirz1/webdavturbo/internal/durable"
	"github.com/alirz1/webdavturbo/internal/ratelimit"
	"github.com/alirz1/webdavturbo/internal/store"
	"github.com/alirz1/webdavturbo/internal/xferlog"
)

// Version is set at build time.
var Version = "dev"

// Handler serves WebDAV requests.
type Handler struct {
	cfg      *config.Config
	shares   map[string]*Share
	order    []*Share
	auth     *auth.Authenticator
	groups   *auth.GroupResolver
	store    *store.Store
	locks    *LockManager
	syncer   *durable.Syncer
	limits   *ratelimit.Registry
	xlog     *xferlog.Logger
	log      *slog.Logger
	proxies  []*net.IPNet
	lanNets  []*net.IPNet
	workers  int
	treeMu   sync.Mutex
	treeUse  map[string]int
	quotaMu  sync.Mutex
	quota    map[string]quotaEntry
	compress bool
	uploads  *uploadArea
	syncMu   sync.Mutex
	syncs    map[string]*shareSync
}

type quotaEntry struct {
	avail, used int64
	at          time.Time
}

// Options bundle the dependencies of a Handler.
type Options struct {
	Config *config.Config
	Store  *store.Store
	Auth   *auth.Authenticator
	Groups *auth.GroupResolver
	XLog   *xferlog.Logger
	Log    *slog.Logger
}

// New creates a handler. Shares whose directory cannot be opened are an error.
func New(o Options) (*Handler, error) {
	c := o.Config
	h := &Handler{
		cfg:      c,
		shares:   map[string]*Share{},
		auth:     o.Auth,
		groups:   o.Groups,
		store:    o.Store,
		syncer:   durable.New(c.Durability.BatchInterval.D()),
		limits:   ratelimit.NewRegistry(),
		xlog:     o.XLog,
		log:      o.Log,
		treeUse:  map[string]int{},
		quota:    map[string]quotaEntry{},
		compress: *c.Compression.Enabled,
	}
	if h.log == nil {
		h.log = slog.Default()
	}
	h.workers = c.Limits.WalkWorkers
	if h.workers == 0 {
		h.workers = min(max(runtime.NumCPU(), 2), 32)
	}
	for _, sc := range c.Shares {
		root, err := os.OpenRoot(sc.Path)
		if err != nil {
			return nil, fmt.Errorf("share %q: %w", sc.Name, err)
		}
		s := &Share{Name: sc.Name, Path: sc.Path, Cfg: sc, Root: root}
		h.shares[sc.Name] = s
		h.order = append(h.order, s)
	}
	for _, p := range c.Listen.TrustedProxies {
		if ip := net.ParseIP(p); ip != nil {
			bits := 32
			if ip.To4() == nil {
				bits = 128
			}
			h.proxies = append(h.proxies, &net.IPNet{IP: ip, Mask: net.CIDRMask(bits, bits)})
		} else if _, n, err := net.ParseCIDR(p); err == nil {
			h.proxies = append(h.proxies, n)
		}
	}
	for _, n := range c.Auth.LANNetworks {
		if _, ipn, err := net.ParseCIDR(n); err == nil {
			h.lanNets = append(h.lanNets, ipn)
		}
	}
	lm, err := NewLockManager(o.Store, c.Limits.LockDefaultTimeout.D(), c.Limits.LockMaxTimeout.D())
	if err != nil {
		return nil, err
	}
	h.locks = lm
	if h.uploads, err = newUploadArea(c.DataDir); err != nil {
		return nil, fmt.Errorf("upload area: %w", err)
	}
	return h, nil
}

// Close flushes pending writes and releases share roots.
func (h *Handler) Close() {
	if h.uploads != nil {
		h.uploads.close()
	}
	h.syncer.Close()
	for _, s := range h.order {
		s.Root.Close()
	}
}

// request carries per-request state.
type request struct {
	w         http.ResponseWriter
	r         *http.Request
	p         *auth.Principal
	ip        string
	secure    bool
	status    int
	bytes     int64
	dest      string
	lists     []ifList
	ifErr     error
	hasIf     bool
	submitted map[string]bool
	base      string // URL prefix of an ownCloud/Nextcloud alias, "" normally
	aliasUser string // user named in a /dav/files/{user} alias
	uploads   bool   // request addresses the chunked-upload area
}

// statusWriter records status and size for logging.
type statusWriter struct {
	http.ResponseWriter
	status int
	n      int64
}

func (s *statusWriter) WriteHeader(code int) {
	if s.status == 0 {
		s.status = code
	}
	s.ResponseWriter.WriteHeader(code)
}

func (s *statusWriter) Write(b []byte) (int, error) {
	if s.status == 0 {
		s.status = http.StatusOK
	}
	n, err := s.ResponseWriter.Write(b)
	s.n += int64(n)
	return n, err
}

// ReadFrom keeps sendfile available for file downloads.
func (s *statusWriter) ReadFrom(r io.Reader) (int64, error) {
	if s.status == 0 {
		s.status = http.StatusOK
	}
	n, err := io.Copy(s.ResponseWriter, r)
	s.n += n
	return n, err
}

func (s *statusWriter) Unwrap() http.ResponseWriter { return s.ResponseWriter }

func (s *statusWriter) Flush() {
	if f, ok := s.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

const allowMethods = "OPTIONS, GET, HEAD, PUT, DELETE, MKCOL, COPY, MOVE, PROPFIND, PROPPATCH, LOCK, UNLOCK, REPORT"

// ServeHTTP implements http.Handler.
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	sw := &statusWriter{ResponseWriter: w}
	rq := &request{w: sw, r: r}
	rq.ip, rq.secure = h.clientInfo(r)
	w.Header().Set("Server", "WebDAV Turbo/"+Version)

	defer func() {
		if v := recover(); v != nil {
			if v == http.ErrAbortHandler {
				panic(v)
			}
			h.log.Error("panic", "method", r.Method, "path", r.URL.Path, "err", v)
			if sw.status == 0 {
				http.Error(sw, "internal error", http.StatusInternalServerError)
			}
		}
		h.logRequest(rq, sw, start)
	}()

	if r.URL.Path == "/.dav/health" {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(sw, `{"status":"ok","version":%q,"started":%d}`+"\n", Version, startTime.Unix())
		return
	}
	if !h.applyAlias(rq) {
		return
	}
	if r.Method == http.MethodOptions {
		h.serveOptions(rq)
		return
	}
	if !h.authenticate(rq) {
		return
	}
	if rq.aliasUser != "" && !strings.EqualFold(rq.aliasUser, rq.p.Name) {
		if rq.p.IsAnonymous() {
			h.challenge(rq)
		} else {
			http.Error(sw, "this URL belongs to another user", http.StatusForbidden)
		}
		return
	}
	if rq.uploads {
		h.serveUploads(rq)
		return
	}
	if hv := r.Header.Get("If"); hv != "" {
		rq.hasIf = true
		rq.lists, rq.ifErr = parseIf(hv)
		rq.submitted = submittedTokens(rq.lists)
	}
	if rq.ifErr != nil {
		http.Error(sw, "malformed If header", http.StatusBadRequest)
		return
	}

	if strings.HasPrefix(r.URL.Path, "/.dav/tree/") || r.URL.Path == "/.dav/tree" {
		h.serveTree(rq)
		return
	}
	if strings.HasPrefix(r.URL.Path, "/.dav/") {
		http.NotFound(sw, r)
		return
	}

	switch r.Method {
	case http.MethodGet, http.MethodHead:
		h.serveGet(rq)
	case http.MethodPut:
		h.servePut(rq)
	case http.MethodDelete:
		h.serveDelete(rq)
	case "MKCOL":
		h.serveMkcol(rq)
	case "COPY", "MOVE":
		h.serveCopyMove(rq)
	case "PROPFIND":
		h.servePropfind(rq)
	case "PROPPATCH":
		h.serveProppatch(rq)
	case "LOCK":
		h.serveLock(rq)
	case "UNLOCK":
		h.serveUnlock(rq)
	case "REPORT":
		h.serveReport(rq)
	default:
		sw.Header().Set("Allow", allowMethods)
		http.Error(sw, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (h *Handler) logRequest(rq *request, sw *statusWriter, start time.Time) {
	r := rq.r
	d := time.Since(start)
	user := ""
	if rq.p != nil {
		user = rq.p.Name
	}
	h.log.Debug("request", "method", r.Method, "path", r.URL.Path, "status", sw.status, "bytes", sw.n, "user", user, "ip", rq.ip, "dur", d)
	if h.xlog == nil || rq.p == nil {
		return
	}
	switch r.Method {
	case "PROPFIND", "OPTIONS", "LOCK", "UNLOCK", "PROPPATCH", http.MethodHead:
		return
	case http.MethodGet:
		if !h.cfg.Logging.TransferLogReads || strings.HasPrefix(r.URL.Path, "/.dav/") {
			return
		}
	}
	n := sw.n
	if r.Method == http.MethodPut {
		n = rq.bytes
	}
	h.xlog.Log(xferlog.Entry{
		Time: start.UTC(), User: user, IP: rq.ip, Method: r.Method, Path: r.URL.Path,
		Dest: rq.dest, Status: sw.status, Bytes: n, Duration: float64(d.Microseconds()) / 1000,
	})
}

// clientInfo returns the client IP and whether the client connection is TLS,
// honouring X-Forwarded-* only from trusted proxies.
func (h *Handler) clientInfo(r *http.Request) (string, bool) {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	secure := r.TLS != nil
	ip := net.ParseIP(host)
	if ip != nil && h.trusted(ip) {
		if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
			parts := strings.Split(xff, ",")
			if c := strings.TrimSpace(parts[len(parts)-1]); net.ParseIP(c) != nil {
				host = c
			}
		}
		if p := r.Header.Get("X-Forwarded-Proto"); p != "" {
			secure = strings.EqualFold(p, "https")
		}
	}
	return host, secure
}

func (h *Handler) trusted(ip net.IP) bool {
	for _, n := range h.proxies {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

// isLAN reports loopback, private (RFC 1918 / ULA, which covers typical
// WireGuard subnets), link-local and configured extra networks.
func (h *Handler) isLAN(host string) bool {
	ip := net.ParseIP(host)
	if ip == nil {
		return false
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() {
		return true
	}
	// 100.64.0.0/10 (carrier-grade NAT) is used by Tailscale and some VPNs.
	if v4 := ip.To4(); v4 != nil && v4[0] == 100 && v4[1]&0xc0 == 64 {
		return true
	}
	for _, n := range h.lanNets {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

// readOnlyMethod reports methods that never modify state.
func readOnlyMethod(m string) bool {
	switch m {
	case http.MethodGet, http.MethodHead, "PROPFIND", "REPORT":
		return true
	}
	return false
}

// authenticate sets rq.p or writes a 401/403 response.
func (h *Handler) authenticate(rq *request) bool {
	r := rq.r
	user, pass, ok := r.BasicAuth()
	if !ok {
		if readOnlyMethod(r.Method) && h.anonymousAllowed(r.URL.Path) {
			rq.p = auth.Anonymous
			return true
		}
		h.challenge(rq)
		return false
	}
	if !rq.secure {
		switch h.cfg.Auth.InsecureBasic {
		case "never":
			http.Error(rq.w, "password authentication requires HTTPS", http.StatusForbidden)
			return false
		case "lan":
			if !h.isLAN(rq.ip) {
				http.Error(rq.w, "password authentication over plain HTTP is only allowed from the local network; use HTTPS", http.StatusForbidden)
				return false
			}
		}
	}
	p, err := h.auth.Authenticate(r.Context(), user, pass, rq.ip)
	if err != nil {
		if errors.Is(err, auth.ErrUnavailable) {
			if r.Context().Err() != nil {
				h.log.Debug("client went away during the password check", "user", user, "ip", rq.ip)
				return false
			}
			h.log.Error("authentication failed", "user", user, "ip", rq.ip, "reason", err)
			rq.w.Header().Set("Retry-After", "10")
			http.Error(rq.w, "cannot check the password with DSM right now", http.StatusServiceUnavailable)
			return false
		}
		h.log.Warn("authentication failed", "user", user, "ip", rq.ip, "reason", err)
		if errors.Is(err, auth.ErrLockedOut) {
			rq.w.Header().Set("Retry-After", strconv.Itoa(int(h.cfg.Auth.LockoutDuration.D().Seconds())))
		}
		h.challenge(rq)
		return false
	}
	rq.p = p
	return true
}

func (h *Handler) challenge(rq *request) {
	rq.w.Header().Set("WWW-Authenticate", fmt.Sprintf(`Basic realm=%q, charset="UTF-8"`, h.cfg.Auth.Realm))
	http.Error(rq.w, "authentication required", http.StatusUnauthorized)
}

func (h *Handler) anonymousAllowed(p string) bool {
	if strings.HasPrefix(p, "/.dav/tree/") {
		p = strings.TrimPrefix(p, "/.dav/tree")
	}
	share, _, err := splitPath(p)
	if err != nil {
		return false
	}
	if share == "" {
		for _, s := range h.order {
			if s.Cfg.Anonymous {
				return true
			}
		}
		return false
	}
	s := h.shares[share]
	return s != nil && s.Cfg.Anonymous
}

// target is a resolved request path.
type target struct {
	root bool // the virtual server root
	res  resource
	acc  access
}

// resolve maps a URL path to a target, writing an error response on failure.
func (h *Handler) resolve(rq *request, p string, need access) (target, bool) {
	shareName, rel, err := splitPath(p)
	if err != nil {
		if errors.Is(err, errHidden) {
			http.NotFound(rq.w, rq.r)
		} else {
			http.Error(rq.w, "bad path", http.StatusBadRequest)
		}
		return target{}, false
	}
	if shareName == "" {
		if need == accessRW {
			http.Error(rq.w, "the server root is read-only", http.StatusForbidden)
			return target{}, false
		}
		return target{root: true, acc: accessRO}, true
	}
	s := h.shares[shareName]
	if s == nil {
		http.NotFound(rq.w, rq.r)
		return target{}, false
	}
	acc := shareAccess(rq.p, s, h.groups)
	if acc == accessNone {
		if rq.p.IsAnonymous() {
			h.challenge(rq)
		} else {
			http.NotFound(rq.w, rq.r) // do not reveal shares the user cannot see
		}
		return target{}, false
	}
	if acc < need {
		if rq.p.IsAnonymous() {
			h.challenge(rq)
		} else {
			http.Error(rq.w, "read-only access", http.StatusForbidden)
		}
		return target{}, false
	}
	res := resource{share: s, rel: rel, prefix: rq.base}.resolveUnicode()
	return target{res: res, acc: acc}, true
}

// visibleShares lists shares the principal may read.
func (h *Handler) visibleShares(p *auth.Principal) []*Share {
	var out []*Share
	for _, s := range h.order {
		if shareAccess(p, s, h.groups) != accessNone {
			out = append(out, s)
		}
	}
	return out
}

// quotaFor returns available and used bytes for the share's filesystem (cached briefly).
func (h *Handler) quotaFor(s *Share) (avail, used int64) {
	h.quotaMu.Lock()
	e, ok := h.quota[s.Name]
	h.quotaMu.Unlock()
	if ok && time.Since(e.at) < 5*time.Second {
		return e.avail, e.used
	}
	var st unix.Statfs_t
	if err := unix.Statfs(s.Path, &st); err != nil {
		return -1, -1
	}
	bs := int64(st.Bsize)
	e = quotaEntry{avail: int64(st.Bavail) * bs, used: int64(st.Blocks-st.Bfree) * bs, at: time.Now()}
	h.quotaMu.Lock()
	h.quota[s.Name] = e
	h.quotaMu.Unlock()
	return e.avail, e.used
}

// limiterChain wraps rq for the effective rate limits of user, groups and share.
func (h *Handler) rates(p *auth.Principal, s *Share) (up, down []rateKey) {
	if p == nil {
		return nil, nil
	}
	var ul, dl int64
	if p.RateLimit != nil {
		ul, dl = int64(p.RateLimit.Upload), int64(p.RateLimit.Download)
	} else if p.Name != "" {
		// the most generous matching group limit applies; 0 means unlimited
		var gu, gd int64 = -1, -1
		for g, rl := range h.cfg.Limits.GroupRateLimits {
			if h.groups != nil && h.groups.InGroup(p.Name, g) {
				gu = moreGenerous(gu, int64(rl.Upload))
				gd = moreGenerous(gd, int64(rl.Download))
			}
		}
		ul, dl = max(gu, 0), max(gd, 0)
	}
	key := "u:" + p.Name
	if p.IsAnonymous() {
		key = "anon"
	}
	if ul > 0 {
		up = append(up, rateKey{key + ":up", ul})
	}
	if dl > 0 {
		down = append(down, rateKey{key + ":down", dl})
	}
	if s != nil && s.Cfg.RateLimit != nil {
		if v := int64(s.Cfg.RateLimit.Upload); v > 0 {
			up = append(up, rateKey{"s:" + s.Name + ":up", v})
		}
		if v := int64(s.Cfg.RateLimit.Download); v > 0 {
			down = append(down, rateKey{"s:" + s.Name + ":down", v})
		}
	}
	return up, down
}

type rateKey struct {
	key string
	bps int64
}

// moreGenerous combines two limits where 0 is unlimited and -1 is unset.
func moreGenerous(a, b int64) int64 {
	switch {
	case a == -1:
		return b
	case a == 0 || b == 0:
		return 0
	default:
		return max(a, b)
	}
}

func (h *Handler) limitReader(ctx context.Context, r io.Reader, keys []rateKey) io.Reader {
	for _, k := range keys {
		r = &ratelimit.Reader{R: r, L: h.limits.Get(k.key, k.bps), Ctx: ctx}
	}
	return r
}

func (h *Handler) limitWriter(ctx context.Context, w http.ResponseWriter, keys []rateKey) http.ResponseWriter {
	for _, k := range keys {
		w = &ratelimit.ResponseWriter{ResponseWriter: w, L: h.limits.Get(k.key, k.bps), Ctx: ctx}
	}
	return w
}

// treeSlot limits concurrent tree streams per user.
func (h *Handler) treeSlot(user string) (func(), bool) {
	h.treeMu.Lock()
	defer h.treeMu.Unlock()
	if h.treeUse[user] >= h.cfg.Limits.MaxTreeStreamsPerUser {
		return nil, false
	}
	h.treeUse[user]++
	return func() {
		h.treeMu.Lock()
		h.treeUse[user]--
		if h.treeUse[user] <= 0 {
			delete(h.treeUse, user)
		}
		h.treeMu.Unlock()
	}, true
}

// compressedWriter returns a writer that compresses when the client accepts it.
// The returned close function must be called to finish the stream.
func (h *Handler) compressedWriter(rq *request) (io.Writer, func() error) {
	w := rq.w
	w.Header().Add("Vary", "Accept-Encoding")
	enc := ""
	if h.compress {
		enc = negotiateEncoding(rq.r.Header.Get("Accept-Encoding"))
	}
	switch enc {
	case "zstd":
		w.Header().Set("Content-Encoding", "zstd")
		zw, err := zstd.NewWriter(w, zstd.WithEncoderLevel(zstd.SpeedFastest), zstd.WithEncoderConcurrency(1), zstd.WithWindowSize(1<<20))
		if err == nil {
			return zw, zw.Close
		}
		w.Header().Del("Content-Encoding")
	case "gzip":
		w.Header().Set("Content-Encoding", "gzip")
		gw, _ := gzip.NewWriterLevel(w, gzip.BestSpeed)
		return gw, gw.Close
	}
	return w, func() error { return nil }
}

// negotiateEncoding picks zstd or gzip from an Accept-Encoding value.
func negotiateEncoding(ae string) string {
	best, bestQ := "", 0.0
	for _, part := range strings.Split(ae, ",") {
		fields := strings.Split(strings.TrimSpace(part), ";")
		name := strings.ToLower(strings.TrimSpace(fields[0]))
		q := 1.0
		for _, f := range fields[1:] {
			f = strings.TrimSpace(f)
			if strings.HasPrefix(f, "q=") {
				if v, err := strconv.ParseFloat(f[2:], 64); err == nil {
					q = v
				}
			}
		}
		if q <= 0 || (name != "zstd" && name != "gzip") {
			continue
		}
		if q > bestQ || (q == bestQ && name == "zstd") {
			best, bestQ = name, q
		}
	}
	return best
}

// flusher flushes the response if possible.
func flush(w io.Writer) {
	switch f := w.(type) {
	case interface{ Flush() error }:
		_ = f.Flush()
	case http.Flusher:
		f.Flush()
	}
}

// fsErrStatus maps filesystem errors to HTTP statuses.
func fsErrStatus(err error) int {
	switch {
	case errors.Is(err, os.ErrNotExist):
		return http.StatusNotFound
	case errors.Is(err, os.ErrPermission):
		return http.StatusForbidden
	case errors.Is(err, os.ErrExist):
		return http.StatusMethodNotAllowed
	case errors.Is(err, syscall.ENOSPC), errors.Is(err, syscall.EDQUOT):
		return http.StatusInsufficientStorage
	case errors.Is(err, syscall.ENOTDIR):
		return http.StatusConflict
	case errors.Is(err, syscall.ENAMETOOLONG), errors.Is(err, syscall.EINVAL):
		return http.StatusBadRequest
	case strings.Contains(err.Error(), "path escapes from parent"):
		return http.StatusForbidden
	}
	return http.StatusInternalServerError
}

func (h *Handler) fsError(rq *request, err error) {
	code := fsErrStatus(err)
	if code == http.StatusInternalServerError {
		h.log.Error("filesystem error", "method", rq.r.Method, "path", rq.r.URL.Path, "err", err)
	}
	http.Error(rq.w, http.StatusText(code), code)
}

// davError writes an error with a DAV:error body naming a precondition.
func davError(w http.ResponseWriter, code int, condition string) {
	w.Header().Set("Content-Type", `application/xml; charset="utf-8"`)
	w.WriteHeader(code)
	fmt.Fprintf(w, `<?xml version="1.0" encoding="utf-8"?>`+"\n"+`<D:error xmlns:D="DAV:">%s</D:error>`+"\n", condition)
}
