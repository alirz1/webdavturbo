package dav

import (
	"bufio"
	"context"
	"crypto/sha1"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/alirz1/webdavturbo/internal/auth"
	"github.com/alirz1/webdavturbo/internal/config"
	"github.com/alirz1/webdavturbo/internal/store"
)

type env struct {
	t    *testing.T
	srv  *httptest.Server
	dir  string
	dir2 string
	h    *Handler
}

const testPass = "correct horse"

var hashOnce sync.Once
var testHash string

func newEnv(t *testing.T, mutate func(c *config.Config)) *env {
	t.Helper()
	hashOnce.Do(func() {
		h, err := auth.HashPassword(testPass)
		if err != nil {
			panic(err)
		}
		testHash = h
	})
	base := t.TempDir()
	dir := filepath.Join(base, "share")
	dir2 := filepath.Join(base, "share2")
	for _, d := range []string{dir, dir2, filepath.Join(base, "data")} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	yml := fmt.Sprintf(`
data_dir: %s
durability:
  mode: none
shares:
  - name: s
    path: %s
    access: {rw: [alice], ro: [bob]}
  - name: t
    path: %s
    access: {rw: [alice]}
users:
  - name: alice
    password_hash: "%s"
  - name: bob
    password_hash: "%s"
`, filepath.Join(base, "data"), dir, dir2, testHash, testHash)
	c, err := config.Parse([]byte(yml))
	if err != nil {
		t.Fatal(err)
	}
	if mutate != nil {
		mutate(c)
		if err := c.Validate(); err != nil {
			t.Fatal(err)
		}
	}
	st, err := store.Open(c.DataDir)
	if err != nil {
		t.Fatal(err)
	}
	groups := auth.NewGroupResolver(time.Minute)
	groups.SetLookup(func(string) ([]string, error) { return nil, nil })
	h, err := New(Options{Config: c, Store: st, Auth: auth.New(c, groups), Groups: groups,
		Log: slog.New(slog.NewTextHandler(io.Discard, nil))})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(h)
	t.Cleanup(func() {
		srv.Close()
		h.Close()
		st.Close()
	})
	return &env{t: t, srv: srv, dir: dir, dir2: dir2, h: h}
}

type resp struct {
	code int
	hdr  http.Header
	body string
}

func (e *env) do(user, method, path string, hdr map[string]string, body string) resp {
	e.t.Helper()
	var rb io.Reader
	if body != "" {
		rb = strings.NewReader(body)
	}
	req, err := http.NewRequest(method, e.srv.URL+path, rb)
	if err != nil {
		e.t.Fatal(err)
	}
	if user != "" {
		req.SetBasicAuth(user, testPass)
	}
	for k, v := range hdr {
		if k == "Host" {
			req.Host = v
			continue
		}
		req.Header.Set(k, v)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(res.Body)
	return resp{res.StatusCode, res.Header, string(b)}
}

func (e *env) want(r resp, code int, what string) {
	e.t.Helper()
	if r.code != code {
		e.t.Fatalf("%s: got %d, want %d; body: %s", what, r.code, code, r.body)
	}
}

func TestBasicOperations(t *testing.T) {
	e := newEnv(t, nil)
	e.want(e.do("", "GET", "/s/", nil, ""), 401, "unauthenticated")
	e.want(e.do("alice", "MKCOL", "/s/a", nil, ""), 201, "mkcol")
	e.want(e.do("alice", "MKCOL", "/s/a", nil, ""), 405, "mkcol exists")
	e.want(e.do("alice", "MKCOL", "/s/x/y", nil, ""), 409, "mkcol no parent")
	e.want(e.do("alice", "MKCOL", "/s/b", nil, "body"), 415, "mkcol body")
	e.want(e.do("alice", "PUT", "/s/a/f.txt", nil, "hello"), 201, "put new")
	e.want(e.do("alice", "PUT", "/s/a/f.txt", nil, "hello2"), 204, "put overwrite")
	e.want(e.do("alice", "PUT", "/s/nope/f.txt", nil, "x"), 409, "put no parent")
	e.want(e.do("alice", "PUT", "/s/a", nil, "x"), 405, "put on collection")
	r := e.do("alice", "GET", "/s/a/f.txt", nil, "")
	e.want(r, 200, "get")
	if r.body != "hello2" {
		t.Fatalf("body %q", r.body)
	}
	r = e.do("alice", "GET", "/s/a/f.txt", map[string]string{"Range": "bytes=1-3"}, "")
	e.want(r, 206, "range")
	if r.body != "ell" {
		t.Fatalf("range body %q", r.body)
	}
	etag := r.hdr.Get("ETag")
	e.want(e.do("alice", "GET", "/s/a/f.txt", map[string]string{"If-None-Match": etag}, ""), 304, "if-none-match")
	e.want(e.do("alice", "PUT", "/s/a/f.txt", map[string]string{"If-Match": `"nope"`}, "z"), 412, "if-match")
	e.want(e.do("alice", "PUT", "/s/a/f.txt", map[string]string{"If-None-Match": "*"}, "z"), 412, "create-only")
	e.want(e.do("alice", "PUT", "/s/a/f.txt", map[string]string{"If-Match": etag}, "z"), 204, "if-match ok")
	e.want(e.do("bob", "PUT", "/s/a/g.txt", nil, "x"), 403, "read-only user")
	e.want(e.do("bob", "GET", "/s/a/f.txt", nil, ""), 200, "read-only get")
	e.want(e.do("bob", "GET", "/t/", nil, ""), 404, "no access share hidden")
	e.want(e.do("alice", "DELETE", "/s/a", nil, ""), 204, "delete collection")
	e.want(e.do("alice", "GET", "/s/a/f.txt", nil, ""), 404, "deleted")
	e.want(e.do("alice", "DELETE", "/s/", nil, ""), 403, "delete share")
}

func TestPathSafety(t *testing.T) {
	e := newEnv(t, nil)
	os.WriteFile(filepath.Join(filepath.Dir(e.dir), "secret"), []byte("x"), 0o644)
	os.Symlink("../secret", filepath.Join(e.dir, "link"))
	os.MkdirAll(filepath.Join(e.dir, "@eaDir"), 0o755)
	for _, p := range []string{"/s/../secret", "/s/%2e%2e/secret", "/s/link", "/s/@eaDir/", "/s/a%00b"} {
		r := e.do("alice", "GET", p, nil, "")
		if r.code == 200 {
			t.Fatalf("%s: unexpectedly served: %s", p, r.body)
		}
	}
	r := e.do("alice", "PROPFIND", "/s/", map[string]string{"Depth": "1"}, "")
	e.want(r, 207, "propfind")
	if strings.Contains(r.body, "link") || strings.Contains(r.body, "eaDir") {
		t.Fatalf("hidden entries listed: %s", r.body)
	}
	e.want(e.do("alice", "PUT", "/s/.webdavturbo-upload-x", nil, "x"), 404, "temp name")
}

var hrefRe = regexp.MustCompile(`<D:href>([^<]*)</D:href>`)

func hrefs(body string) []string {
	var out []string
	for _, m := range hrefRe.FindAllStringSubmatch(body, -1) {
		out = append(out, m[1])
	}
	return out
}

func TestPropfind(t *testing.T) {
	e := newEnv(t, nil)
	e.do("alice", "MKCOL", "/s/d", nil, "")
	e.do("alice", "MKCOL", "/s/d/e", nil, "")
	e.do("alice", "PUT", "/s/d/e/f", nil, "abc")
	e.do("alice", "PUT", "/s/d/g h.txt", nil, "abcd")

	r := e.do("alice", "PROPFIND", "/s/d", map[string]string{"Depth": "0"}, "")
	e.want(r, 207, "depth 0")
	if got := hrefs(r.body); len(got) != 1 || got[0] != "/s/d/" {
		t.Fatalf("depth 0 hrefs %v", got)
	}
	r = e.do("alice", "PROPFIND", "/s/d/", map[string]string{"Depth": "1"}, "")
	if got := hrefs(r.body); strings.Join(got, ",") != "/s/d/,/s/d/e/,/s/d/g%20h.txt" {
		t.Fatalf("depth 1 hrefs %v", got)
	}
	r = e.do("alice", "PROPFIND", "/s/d/", map[string]string{"Depth": "infinity"}, "")
	if got := hrefs(r.body); strings.Join(got, ",") != "/s/d/,/s/d/e/,/s/d/e/f,/s/d/g%20h.txt" {
		t.Fatalf("infinity hrefs %v", got)
	}
	if !strings.Contains(r.body, "<D:getcontentlength>3</D:getcontentlength>") {
		t.Fatalf("allprop missing length: %s", r.body)
	}
	r = e.do("alice", "PROPFIND", "/s/d/", map[string]string{"Depth": "0"},
		`<?xml version="1.0"?><propfind xmlns="DAV:"><propname/></propfind>`)
	if !strings.Contains(r.body, "<D:resourcetype/>") || !strings.Contains(r.body, "<D:quota-available-bytes/>") {
		t.Fatalf("propname: %s", r.body)
	}
	e.want(e.do("alice", "PROPFIND", "/s/d/", map[string]string{"Depth": "2"}, ""), 400, "bad depth")
	e.want(e.do("alice", "PROPFIND", "/s/d/", nil, "<not-xml"), 400, "bad xml")
	e.want(e.do("alice", "PROPFIND", "/s/zz", nil, ""), 404, "missing")
	r = e.do("bob", "PROPFIND", "/", map[string]string{"Depth": "1"}, "")
	if got := hrefs(r.body); strings.Join(got, ",") != "/,/s/" {
		t.Fatalf("root listing for bob %v", got)
	}
	// compressed
	req, _ := http.NewRequest("PROPFIND", e.srv.URL+"/s/d/", nil)
	req.SetBasicAuth("alice", testPass)
	req.Header.Set("Depth", "infinity")
	req.Header.Set("Accept-Encoding", "gzip")
	res, err := http.DefaultTransport.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.Header.Get("Content-Encoding") != "gzip" {
		t.Fatalf("expected gzip, got %q", res.Header.Get("Content-Encoding"))
	}
}

func TestPropfindLimit(t *testing.T) {
	e := newEnv(t, func(c *config.Config) { c.Limits.PropfindMaxEntries = 3 })
	for i := 0; i < 6; i++ {
		e.do("alice", "PUT", fmt.Sprintf("/s/f%d", i), nil, "x")
	}
	r := e.do("alice", "PROPFIND", "/s/", map[string]string{"Depth": "infinity"}, "")
	e.want(r, 207, "limited")
	if !strings.Contains(r.body, "507 Insufficient Storage") || !strings.Contains(r.body, "number-of-matches-within-limits") {
		t.Fatalf("no truncation marker: %s", r.body)
	}
	e2 := newEnv(t, func(c *config.Config) { f := false; c.Shares[0].DepthInfinity = &f })
	r = e2.do("alice", "PROPFIND", "/s/", map[string]string{"Depth": "infinity"}, "")
	e2.want(r, 403, "finite depth")
	if !strings.Contains(r.body, "propfind-finite-depth") {
		t.Fatal(r.body)
	}
}

func TestProppatch(t *testing.T) {
	e := newEnv(t, nil)
	e.do("alice", "PUT", "/s/f", nil, "x")
	body := `<?xml version="1.0"?><D:propertyupdate xmlns:D="DAV:" xmlns:Z="http://example.com/ns">
<D:set><D:prop><Z:author>Ann &amp; <Z:b>Bo</Z:b></Z:author>
<D:getlastmodified>Mon, 01 Jan 2024 00:00:00 GMT</D:getlastmodified></D:prop></D:set></D:propertyupdate>`
	r := e.do("alice", "PROPPATCH", "/s/f", nil, body)
	e.want(r, 207, "proppatch")
	if strings.Count(r.body, "200 OK") != 1 {
		t.Fatalf("proppatch: %s", r.body)
	}
	fi, _ := os.Stat(filepath.Join(e.dir, "f"))
	if !fi.ModTime().Equal(time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC)) {
		t.Fatalf("mtime not set: %v", fi.ModTime())
	}
	r = e.do("alice", "PROPFIND", "/s/f", map[string]string{"Depth": "0"},
		`<propfind xmlns="DAV:"><prop><author xmlns="http://example.com/ns"/></prop></propfind>`)
	if !strings.Contains(r.body, `Ann &amp; <b xmlns="http://example.com/ns">Bo</b>`) {
		t.Fatalf("dead prop: %s", r.body)
	}
	// protected property makes the whole request fail
	body = `<D:propertyupdate xmlns:D="DAV:" xmlns:Z="urn:z"><D:set><D:prop><Z:a>1</Z:a><D:getetag>x</D:getetag></D:prop></D:set></D:propertyupdate>`
	r = e.do("alice", "PROPPATCH", "/s/f", nil, body)
	if !strings.Contains(r.body, "403 Forbidden") || !strings.Contains(r.body, "424 Failed Dependency") {
		t.Fatalf("atomicity: %s", r.body)
	}
	r = e.do("alice", "PROPFIND", "/s/f", map[string]string{"Depth": "0"}, `<propfind xmlns="DAV:"><prop><a xmlns="urn:z"/></prop></propfind>`)
	if !strings.Contains(r.body, "404 Not Found") {
		t.Fatalf("failed proppatch was applied: %s", r.body)
	}
	// allprop lists dead properties once, after the live ones, plus DAV:include
	r = e.do("alice", "PROPFIND", "/s/f", map[string]string{"Depth": "0"},
		`<propfind xmlns="DAV:"><allprop/><include><getetag/><quota-used-bytes/></include></propfind>`)
	if strings.Count(r.body, "Ann &amp;") != 1 || strings.Count(r.body, "<D:getetag>") != 1 ||
		strings.Index(r.body, "<D:supportedlock>") > strings.Index(r.body, "Ann &amp;") {
		t.Fatalf("allprop: %s", r.body)
	}
	// props follow MOVE
	e.want(e.do("alice", "MOVE", "/s/f", map[string]string{"Destination": "/s/g"}, ""), 201, "move")
	r = e.do("alice", "PROPFIND", "/s/g", map[string]string{"Depth": "0"},
		`<propfind xmlns="DAV:"><prop><author xmlns="http://example.com/ns"/></prop></propfind>`)
	if !strings.Contains(r.body, "Ann") {
		t.Fatalf("props lost on move: %s", r.body)
	}
}

func TestCopyMove(t *testing.T) {
	e := newEnv(t, nil)
	e.do("alice", "MKCOL", "/s/src", nil, "")
	e.do("alice", "MKCOL", "/s/src/sub", nil, "")
	e.do("alice", "PUT", "/s/src/sub/f", nil, "data")
	e.want(e.do("alice", "COPY", "/s/src", map[string]string{"Destination": e.srv.URL + "/s/dst"}, ""), 201, "copy tree")
	if b, _ := os.ReadFile(filepath.Join(e.dir, "dst/sub/f")); string(b) != "data" {
		t.Fatal("copy content")
	}
	e.want(e.do("alice", "COPY", "/s/src", map[string]string{"Destination": "/s/dst", "Overwrite": "F"}, ""), 412, "no overwrite")
	e.want(e.do("alice", "COPY", "/s/src", map[string]string{"Destination": "/s/dst"}, ""), 204, "overwrite")
	e.want(e.do("alice", "COPY", "/s/src", map[string]string{"Destination": "/s/src/sub/x"}, ""), 403, "copy into self")
	e.want(e.do("alice", "COPY", "/s/src", map[string]string{"Destination": "/s/src"}, ""), 403, "copy to self")
	e.want(e.do("alice", "COPY", "/s/src", map[string]string{"Destination": "/s/no/x"}, ""), 409, "no parent")
	e.want(e.do("alice", "COPY", "/s/src", map[string]string{"Destination": "/s/shallow", "Depth": "0"}, ""), 201, "depth 0")
	if ents, _ := os.ReadDir(filepath.Join(e.dir, "shallow")); len(ents) != 0 {
		t.Fatal("depth 0 copied members")
	}
	e.want(e.do("alice", "MOVE", "/s/src", map[string]string{"Destination": "/s/moved", "Depth": "0"}, ""), 400, "move depth 0")
	e.want(e.do("alice", "MOVE", "/s/src", map[string]string{"Destination": "/s/moved"}, ""), 201, "move")
	if _, err := os.Stat(filepath.Join(e.dir, "src")); !os.IsNotExist(err) {
		t.Fatal("source remains")
	}
	// cross-share move
	e.want(e.do("alice", "MOVE", "/s/moved", map[string]string{"Destination": "/t/moved"}, ""), 201, "cross-share move")
	if b, _ := os.ReadFile(filepath.Join(e.dir2, "moved/sub/f")); string(b) != "data" {
		t.Fatal("cross share content")
	}
	e.want(e.do("bob", "COPY", "/s/dst", map[string]string{"Destination": "/s/bobcopy"}, ""), 403, "bob write")
	e.want(e.do("alice", "COPY", "/s/missing", map[string]string{"Destination": "/s/x"}, ""), 404, "missing src")
	e.want(e.do("alice", "COPY", "/s/dst", nil, ""), 400, "no destination")
}

func TestLocks(t *testing.T) {
	e := newEnv(t, nil)
	e.do("alice", "PUT", "/s/f", nil, "x")
	lockBody := `<?xml version="1.0"?><D:lockinfo xmlns:D="DAV:"><D:lockscope><D:exclusive/></D:lockscope><D:locktype><D:write/></D:locktype><D:owner><D:href>alice</D:href></D:owner></D:lockinfo>`
	r := e.do("alice", "LOCK", "/s/f", map[string]string{"Timeout": "Second-600"}, lockBody)
	e.want(r, 200, "lock")
	tok := strings.Trim(r.hdr.Get("Lock-Token"), "<>")
	if !strings.HasPrefix(tok, "urn:uuid:") || !strings.Contains(r.body, "<D:owner><href xmlns=\"DAV:\">alice</href></D:owner>") {
		t.Fatalf("lock response: %s / %s", tok, r.body)
	}
	e.want(e.do("alice", "PUT", "/s/f", nil, "y"), 423, "put without token")
	e.want(e.do("alice", "PUT", "/s/f", map[string]string{"If": "(<" + tok + ">)"}, "y"), 204, "put with token")
	e.want(e.do("alice", "PUT", "/s/f", map[string]string{"If": "(<urn:uuid:bogus>)"}, "y"), 412, "wrong token")
	e.want(e.do("alice", "LOCK", "/s/f", nil, lockBody), 423, "conflicting lock")
	e.want(e.do("alice", "DELETE", "/s/f", nil, ""), 423, "delete locked")
	e.want(e.do("alice", "MOVE", "/s/f", map[string]string{"Destination": "/s/g"}, ""), 423, "move locked")
	// refresh
	r = e.do("alice", "LOCK", "/s/f", map[string]string{"If": "(<" + tok + ">)", "Timeout": "Second-100"}, "")
	e.want(r, 200, "refresh")
	if !strings.Contains(r.body, "Second-") {
		t.Fatal(r.body)
	}
	e.want(e.do("alice", "UNLOCK", "/s/f", map[string]string{"Lock-Token": "<urn:uuid:nope>"}, ""), 409, "unlock wrong")
	e.want(e.do("alice", "UNLOCK", "/s/f", map[string]string{"Lock-Token": "<" + tok + ">"}, ""), 204, "unlock")
	e.want(e.do("alice", "PUT", "/s/f", nil, "z"), 204, "put after unlock")

	// collection lock with depth infinity protects members and membership
	e.do("alice", "MKCOL", "/s/c", nil, "")
	e.do("alice", "PUT", "/s/c/m", nil, "x")
	r = e.do("alice", "LOCK", "/s/c/", map[string]string{"Depth": "infinity"}, lockBody)
	e.want(r, 200, "lock collection")
	ctok := strings.Trim(r.hdr.Get("Lock-Token"), "<>")
	e.want(e.do("alice", "PUT", "/s/c/m", nil, "y"), 423, "member locked")
	e.want(e.do("alice", "PUT", "/s/c/new", nil, "y"), 423, "membership locked")
	e.want(e.do("alice", "PUT", "/s/c/new", map[string]string{"If": "</s/c/> (<" + ctok + ">)"}, "y"), 201, "tagged token")
	e.want(e.do("alice", "LOCK", "/s/c/m", nil, lockBody), 423, "lock under exclusive")
	e.want(e.do("alice", "DELETE", "/s/c", map[string]string{"If": "(<" + ctok + ">)"}, ""), 204, "delete with token")
	if l := e.h.locks.Covering("s", "c"); len(l) != 0 {
		t.Fatal("lock survived delete")
	}

	// shared locks coexist; lock on unmapped URL creates the file
	shared := strings.Replace(lockBody, "<D:exclusive/>", "<D:shared/>", 1)
	r = e.do("alice", "LOCK", "/s/new.txt", nil, shared)
	e.want(r, 201, "lock-null")
	e.want(e.do("alice", "LOCK", "/s/new.txt", nil, shared), 200, "second shared")
	if fi, err := os.Stat(filepath.Join(e.dir, "new.txt")); err != nil || fi.Size() != 0 {
		t.Fatal("empty resource not created")
	}
	// another user cannot use alice's token
	r = e.do("alice", "LOCK", "/s/f", nil, lockBody)
	tok2 := strings.Trim(r.hdr.Get("Lock-Token"), "<>")
	e.h.cfg.Shares[0].Access.RW = append(e.h.cfg.Shares[0].Access.RW, "bob")
	e.h.shares["s"].Cfg.Access.RW = append(e.h.shares["s"].Cfg.Access.RW, "bob")
	e.want(e.do("bob", "PUT", "/s/f", map[string]string{"If": "(<" + tok2 + ">)"}, "b"), 423, "foreign token")
	e.want(e.do("bob", "UNLOCK", "/s/f", map[string]string{"Lock-Token": "<" + tok2 + ">"}, ""), 403, "foreign unlock")
}

func TestLocksPersist(t *testing.T) {
	dir := t.TempDir()
	st, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	lm, _ := NewLockManager(st, time.Minute, time.Hour)
	l, err := lm.Create("s", "a", 0, true, "", "alice", 0)
	if err != nil {
		t.Fatal(err)
	}
	st.Close()
	st, _ = store.Open(dir)
	defer st.Close()
	lm2, err := NewLockManager(st, time.Minute, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := lm2.Get(l.Token); !ok {
		t.Fatal("lock not restored")
	}
	lm2.now = func() time.Time { return time.Now().Add(2 * time.Minute) }
	if _, ok := lm2.Get(l.Token); ok {
		t.Fatal("expired lock returned")
	}
}

func TestPutMtimeChecksum(t *testing.T) {
	e := newEnv(t, nil)
	data := strings.Repeat("0123456789", 300000) // 3 MB, several pipeline buffers
	sum := sha1.Sum([]byte(data))
	want := hex.EncodeToString(sum[:])
	r := e.do("alice", "PUT", "/s/big", map[string]string{"X-OC-Mtime": "1600000000", "OC-Checksum": "SHA1:" + want}, data)
	e.want(r, 201, "put")
	if r.hdr.Get("X-OC-Mtime") != "accepted" {
		t.Fatal("mtime not accepted")
	}
	fi, _ := os.Stat(filepath.Join(e.dir, "big"))
	if fi.ModTime().Unix() != 1600000000 || fi.Size() != int64(len(data)) {
		t.Fatalf("mtime/size %v %d", fi.ModTime(), fi.Size())
	}
	r = e.do("alice", "PROPFIND", "/s/big", map[string]string{"Depth": "0"},
		`<propfind xmlns="DAV:"><prop><checksums xmlns="http://owncloud.org/ns"/></prop></propfind>`)
	if !strings.Contains(r.body, "SHA1:"+want) {
		t.Fatalf("checksum: %s", r.body)
	}
	e.want(e.do("alice", "PUT", "/s/bad", map[string]string{"OC-Checksum": "SHA1:0000"}, "abc"), 400, "checksum mismatch")
	if _, err := os.Stat(filepath.Join(e.dir, "bad")); !os.IsNotExist(err) {
		t.Fatal("bad upload kept")
	}
	ents, _ := os.ReadDir(e.dir)
	for _, en := range ents {
		if strings.HasPrefix(en.Name(), uploadTempPrefix) {
			t.Fatal("temp file left behind")
		}
	}
}

func TestTreeEndpoint(t *testing.T) {
	e := newEnv(t, nil)
	for _, d := range []string{"a", "a/b", "c"} {
		e.do("alice", "MKCOL", "/s/"+d, nil, "")
	}
	for _, f := range []string{"a/1", "a/b/2", "a/b/3", "c/4", "z"} {
		e.do("alice", "PUT", "/s/"+f, nil, "x")
	}
	paths := func(body string) (out []string, end map[string]any) {
		sc := bufio.NewScanner(strings.NewReader(body))
		first := true
		for sc.Scan() {
			var m map[string]any
			if err := json.Unmarshal(sc.Bytes(), &m); err != nil {
				t.Fatalf("bad json line %q", sc.Text())
			}
			if first {
				first = false
				continue
			}
			if _, ok := m["end"]; ok {
				end = m
				continue
			}
			out = append(out, m["p"].(string))
		}
		return
	}
	r := e.do("alice", "GET", "/.dav/tree/s/", nil, "")
	e.want(r, 200, "tree")
	got, end := paths(r.body)
	if strings.Join(got, ",") != "a/,a/1,a/b/,a/b/2,a/b/3,c/,c/4,z" || end["end"] != true {
		t.Fatalf("tree %v %v", got, end)
	}
	for cursor, want := range map[string]string{
		"a/":    "a/1,a/b/,a/b/2,a/b/3,c/,c/4,z",
		"a/b/2": "a/b/3,c/,c/4,z",
		"a/b/":  "a/b/2,a/b/3,c/,c/4,z",
		"c/4":   "z",
		"b":     "c/,c/4,z",
	} {
		r = e.do("alice", "GET", "/.dav/tree/s/?cursor="+cursor, nil, "")
		got, _ = paths(r.body)
		if strings.Join(got, ",") != want {
			t.Fatalf("cursor %s: %v", cursor, got)
		}
	}
	r = e.do("alice", "GET", "/.dav/tree/s/a/?depth=1", nil, "")
	got, _ = paths(r.body)
	if strings.Join(got, ",") != "1,b/" {
		t.Fatalf("depth 1: %v", got)
	}
	e2 := newEnv(t, func(c *config.Config) { c.Limits.PropfindMaxEntries = 0 })
	_ = e2
	e.want(e.do("alice", "GET", "/.dav/tree/s/?fields=bogus", nil, ""), 400, "bad field")
	e.want(e.do("alice", "GET", "/.dav/tree/s/z", nil, ""), 400, "file")
}

func TestTreeLargeParallel(t *testing.T) {
	e := newEnv(t, func(c *config.Config) { c.Limits.WalkWorkers = 8 })
	want := 0
	for i := 0; i < 40; i++ {
		d := filepath.Join(e.dir, fmt.Sprintf("d%02d", i))
		os.Mkdir(d, 0o755)
		want++
		for j := 0; j < 25; j++ {
			os.WriteFile(filepath.Join(d, fmt.Sprintf("f%02d", j)), nil, 0o644)
			want++
		}
	}
	for round := 0; round < 3; round++ {
		r := e.do("alice", "GET", "/.dav/tree/s/", nil, "")
		lines := strings.Split(strings.TrimSpace(r.body), "\n")
		if len(lines) != want+2 {
			t.Fatalf("got %d lines want %d", len(lines), want+2)
		}
		prev := ""
		for _, l := range lines[1 : len(lines)-1] {
			var m map[string]any
			json.Unmarshal([]byte(l), &m)
			p := strings.TrimSuffix(m["p"].(string), "/")
			if p <= prev {
				t.Fatalf("order: %s after %s", p, prev)
			}
			prev = p
		}
	}
}

func TestUnicodeNormalization(t *testing.T) {
	e := newEnv(t, nil)
	nfd := "Müller.txt" // decomposed ü
	os.WriteFile(filepath.Join(e.dir, nfd), []byte("x"), 0o644)
	e.want(e.do("alice", "GET", "/s/M%C3%BCller.txt", nil, ""), 200, "nfc request for nfd file")
	e.want(e.do("alice", "PUT", "/s/M%C3%BCller.txt", nil, "y"), 204, "overwrite via nfc")
	ents, _ := os.ReadDir(e.dir)
	if len(ents) != 1 {
		t.Fatalf("duplicate created: %v", ents)
	}
}

func TestRecycleBin(t *testing.T) {
	e := newEnv(t, nil)
	os.Mkdir(filepath.Join(e.dir, "#recycle"), 0o755)
	e.do("alice", "MKCOL", "/s/d", nil, "")
	e.do("alice", "PUT", "/s/d/f", nil, "x")
	e.want(e.do("alice", "DELETE", "/s/d/f", nil, ""), 204, "delete")
	if _, err := os.Stat(filepath.Join(e.dir, "#recycle/d/f")); err != nil {
		t.Fatal("not in recycle bin")
	}
	e.do("alice", "PUT", "/s/d/f", nil, "y")
	e.want(e.do("alice", "DELETE", "/s/d/f", nil, ""), 204, "delete again")
	if _, err := os.Stat(filepath.Join(e.dir, "#recycle/d/f (1)")); err != nil {
		t.Fatal("second copy not kept")
	}
	e.want(e.do("alice", "GET", "/s/%23recycle/d/f", nil, ""), 404, "recycle hidden")
}

func TestAnonymousAndRates(t *testing.T) {
	e := newEnv(t, func(c *config.Config) {
		c.Shares[1].Anonymous = true
		c.Users[0].RateLimit = &config.RateLimit{Download: 256 << 10}
	})
	os.WriteFile(filepath.Join(e.dir2, "pub"), []byte("public"), 0o644)
	e.want(e.do("", "GET", "/t/pub", nil, ""), 200, "anonymous read")
	e.want(e.do("", "PUT", "/t/pub2", nil, "x"), 401, "anonymous write")
	e.want(e.do("", "GET", "/s/", nil, ""), 401, "anonymous other share")
	r := e.do("", "PROPFIND", "/", map[string]string{"Depth": "1"}, "")
	if got := hrefs(r.body); strings.Join(got, ",") != "/,/t/" {
		t.Fatalf("anonymous root %v", got)
	}
	os.WriteFile(filepath.Join(e.dir, "big"), make([]byte, 512<<10), 0o644)
	start := time.Now()
	e.want(e.do("alice", "GET", "/s/big", nil, ""), 200, "limited get")
	if d := time.Since(start); d < 900*time.Millisecond {
		t.Fatalf("rate limit not applied: %v", d)
	}
}

func TestAuthLockout(t *testing.T) {
	e := newEnv(t, func(c *config.Config) { c.Auth.MaxFailures = 3 })
	for i := 0; i < 3; i++ {
		req, _ := http.NewRequest("GET", e.srv.URL+"/s/", nil)
		req.SetBasicAuth("alice", "wrong")
		res, _ := http.DefaultClient.Do(req)
		res.Body.Close()
	}
	e.want(e.do("alice", "GET", "/s/", nil, ""), 401, "locked out even with correct password")
}

func TestOptionsAndHealth(t *testing.T) {
	e := newEnv(t, nil)
	r := e.do("", "OPTIONS", "/s/", nil, "")
	e.want(r, 200, "options")
	if r.hdr.Get("DAV") != "1, 2, 3, x-tree" || !strings.Contains(r.hdr.Get("Allow"), "PROPFIND") {
		t.Fatal(r.hdr)
	}
	r = e.do("", "GET", "/.dav/health", nil, "")
	e.want(r, 200, "health")
}

func TestIfHeaderParse(t *testing.T) {
	cases := map[string]int{
		`(<urn:uuid:1>)`: 1,
		`(<urn:uuid:1> ["e1"]) (Not <DAV:no-lock>)`: 2,
		`</a/b> (<urn:uuid:1>) </c> (["x"])`:        2,
	}
	for in, n := range cases {
		l, err := parseIf(in)
		if err != nil || len(l) != n {
			t.Fatalf("%s: %v %d", in, err, len(l))
		}
	}
	for _, bad := range []string{"", "(", "()", "<a>", "(<a>) </b> (<c>)", "(foo)"} {
		if _, err := parseIf(bad); err == nil {
			t.Fatalf("%q parsed", bad)
		}
	}
	l, _ := parseIf(`(Not <DAV:no-lock> ["e"])`)
	if !l[0].conds[0].not || l[0].conds[1].etag != `"e"` {
		t.Fatal(l)
	}
}

func TestCopyHashed(t *testing.T) {
	for _, n := range []int{0, 1, ioBufSize - 1, ioBufSize, ioBufSize + 1, 3*ioBufSize + 17, (pipeDepth+3)*ioBufSize + 5} {
		data := make([]byte, n)
		for i := range data {
			data[i] = byte(i * 7)
		}
		var out strings.Builder
		got, s, err := copyHashed(&out, strings.NewReader(string(data)), []string{"sha1", "md5"})
		if err != nil || got != int64(n) || out.String() != string(data) {
			t.Fatalf("n=%d: %v %d", n, err, got)
		}
		h := sha1.Sum(data)
		if s.SHA1 != hex.EncodeToString(h[:]) {
			t.Fatalf("n=%d sha1", n)
		}
	}
}

func TestXMLEscape(t *testing.T) {
	in := "a<b>&\"'\x01\r\xffü"
	got := xmlEsc(in)
	want := "a&lt;b&gt;&amp;&quot;&#39;�&#xD;�ü"
	if got != want {
		t.Fatalf("got %q want %q", got, want)
	}
}

func TestRejectDTD(t *testing.T) {
	body := `<?xml version="1.0"?><!DOCTYPE x [<!ENTITY a "aaaa">]><D:propfind xmlns:D="DAV:"><D:allprop/></D:propfind>`
	if _, err := parsePropfind([]byte(body)); err == nil {
		t.Fatal("DTD accepted")
	}
}

func TestContextCancelWalk(t *testing.T) {
	e := newEnv(t, nil)
	for i := 0; i < 50; i++ {
		os.WriteFile(filepath.Join(e.dir, fmt.Sprintf("f%d", i)), nil, 0o644)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	w := newWalker(e.h.shares["s"], 4)
	err := w.walk(ctx, "", depthInfinity, "", func(string, os.FileInfo, int) error { return nil }, nil)
	if err == nil {
		t.Fatal("expected context error")
	}
}

func TestEmptyPrefixNamespaceRejected(t *testing.T) {
	body := []byte(`<D:propfind xmlns:D="DAV:"><D:prop><bar:foo xmlns:bar=""/></D:prop></D:propfind>`)
	if _, err := parsePropfind(body); err == nil {
		t.Fatal("expected error for xmlns:bar=\"\"")
	}
	ok := []byte(`<D:propfind xmlns:D="DAV:"><D:prop><foo xmlns=""/></D:prop></D:propfind>`)
	if _, err := parsePropfind(ok); err != nil {
		t.Fatalf("default empty namespace must be allowed: %v", err)
	}
}
