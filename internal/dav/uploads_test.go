package dav

import (
	"crypto/md5"
	"crypto/sha1"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestAliasPaths(t *testing.T) {
	e := newEnv(t, nil)
	e.want(e.do("alice", "PUT", "/remote.php/dav/files/alice/s/a.txt", nil, "hello"), 201, "PUT via alias")
	r := e.do("alice", "GET", "/s/a.txt", nil, "")
	e.want(r, 200, "GET plain")
	if r.body != "hello" {
		t.Fatalf("body %q", r.body)
	}
	r = e.do("alice", "PROPFIND", "/remote.php/dav/files/alice/s/", map[string]string{"Depth": "1"}, "")
	e.want(r, 207, "PROPFIND alias")
	if !strings.Contains(r.body, "<D:href>/remote.php/dav/files/alice/s/a.txt</D:href>") {
		t.Fatalf("hrefs must use the alias prefix:\n%s", r.body)
	}
	r = e.do("alice", "PROPFIND", "/remote.php/webdav/", map[string]string{"Depth": "1"}, "")
	e.want(r, 207, "PROPFIND webdav alias root")
	if !strings.Contains(r.body, "<D:href>/remote.php/webdav/s/</D:href>") {
		t.Fatalf("root listing hrefs:\n%s", r.body)
	}
	// short /dav alias, MOVE with an alias Destination
	e.want(e.do("alice", "MOVE", "/dav/files/alice/s/a.txt", map[string]string{"Destination": e.srv.URL + "/dav/files/alice/s/b.txt"}, ""), 201, "MOVE via alias")
	if _, err := os.Stat(filepath.Join(e.dir, "b.txt")); err != nil {
		t.Fatal(err)
	}
	// another user's alias is refused
	e.want(e.do("bob", "PROPFIND", "/remote.php/dav/files/alice/s/", map[string]string{"Depth": "0"}, ""), 403, "foreign alias")
	e.want(e.do("alice", "MOVE", "/s/b.txt", map[string]string{"Destination": e.srv.URL + "/remote.php/dav/files/bob/s/c.txt"}, ""), 502, "foreign alias destination")
}

func TestChunkedUploadV2(t *testing.T) {
	e := newEnv(t, nil)
	up := "/remote.php/dav/uploads/alice/xfer-1"
	dest := e.srv.URL + "/remote.php/dav/files/alice/s/big.bin"
	h := map[string]string{"Destination": dest}
	e.want(e.do("alice", "MKCOL", up, h, ""), 201, "MKCOL session")
	e.want(e.do("alice", "MKCOL", up, h, ""), 405, "MKCOL again")
	parts := []string{strings.Repeat("a", 4096), strings.Repeat("b", 4096), "tail"}
	full := strings.Join(parts, "")
	for i, p := range parts {
		hh := map[string]string{"Destination": dest, "OC-Total-Length": fmt.Sprint(len(full))}
		e.want(e.do("alice", "PUT", fmt.Sprintf("%s/%05d", up, i+1), hh, p), 201, "PUT chunk")
	}
	r := e.do("alice", "PROPFIND", up, map[string]string{"Depth": "1"}, "")
	e.want(r, 207, "PROPFIND session")
	if strings.Count(r.body, "<D:getcontentlength>") != 3 {
		t.Fatalf("expected 3 chunks listed:\n%s", r.body)
	}
	e.want(e.do("alice", "GET", up+"/00001", nil, ""), 403, "GET chunk")
	sh := sha1.Sum([]byte(full))
	mh := map[string]string{
		"Destination":     dest,
		"OC-Total-Length": fmt.Sprint(len(full)),
		"X-OC-Mtime":      "1700000000",
		"OC-Checksum":     "SHA1:" + hex.EncodeToString(sh[:]),
	}
	r = e.do("alice", "MOVE", up+"/.file", mh, "")
	e.want(r, 201, "MOVE .file")
	if r.hdr.Get("X-OC-Mtime") != "accepted" || r.hdr.Get("OC-ETag") == "" {
		t.Fatalf("headers %v", r.hdr)
	}
	b, err := os.ReadFile(filepath.Join(e.dir, "big.bin"))
	if err != nil || string(b) != full {
		t.Fatalf("assembled content wrong (%d bytes, err %v)", len(b), err)
	}
	fi, _ := os.Stat(filepath.Join(e.dir, "big.bin"))
	if !fi.ModTime().Equal(time.Unix(1700000000, 0)) {
		t.Fatalf("mtime %v", fi.ModTime())
	}
	// checksums are reported
	r = e.do("alice", "PROPFIND", "/s/big.bin", map[string]string{"Depth": "0"}, `<?xml version="1.0"?><d:propfind xmlns:d="DAV:" xmlns:oc="http://owncloud.org/ns"><d:prop><oc:checksums/></d:prop></d:propfind>`)
	m5 := md5.Sum([]byte(full))
	if !strings.Contains(strings.ToLower(r.body), hex.EncodeToString(sh[:])) || !strings.Contains(strings.ToLower(r.body), hex.EncodeToString(m5[:])) {
		t.Fatalf("checksums missing:\n%s", r.body)
	}
	// session is gone
	e.want(e.do("alice", "PROPFIND", up, map[string]string{"Depth": "0"}, ""), 404, "session removed")
}

func TestChunkedUploadRclone(t *testing.T) {
	e := newEnv(t, nil)
	up := "/dav/uploads/alice/rclone-chunked-upload-0123"
	e.want(e.do("alice", "MKCOL", up+"/", nil, ""), 201, "MKCOL")
	data := strings.Repeat("x", 10000) + strings.Repeat("y", 777)
	// out of order arrival
	e.want(e.do("alice", "PUT", up+"/000000000010000-000000000010776", nil, data[10000:]), 201, "PUT 2")
	e.want(e.do("alice", "PUT", up+"/000000000000000-000000000009999", nil, data[:10000]), 201, "PUT 1")
	e.want(e.do("alice", "PUT", up+"/000000000000000-000000000000009", nil, "short"), 400, "range length mismatch")
	r := e.do("alice", "MOVE", up+"/.file", map[string]string{"Destination": e.srv.URL + "/dav/files/alice/t/r.bin", "OC-Total-Length": "10777"}, "")
	e.want(r, 201, "MOVE .file")
	b, _ := os.ReadFile(filepath.Join(e.dir2, "r.bin"))
	if string(b) != data {
		t.Fatalf("content mismatch: %d bytes", len(b))
	}
}

func TestChunkedUploadErrors(t *testing.T) {
	e := newEnv(t, nil)
	up := "/remote.php/dav/uploads/alice/x"
	e.want(e.do("alice", "PUT", up+"/1", nil, "data"), 409, "PUT without session")
	e.want(e.do("alice", "MKCOL", up, nil, ""), 201, "MKCOL")
	e.want(e.do("alice", "PUT", up+"/notanumber", nil, "data"), 400, "bad chunk name")
	e.want(e.do("alice", "PUT", up+"/1", nil, "data"), 201, "PUT")
	e.want(e.do("alice", "MOVE", up+"/.file", map[string]string{"Destination": e.srv.URL + "/s/f", "OC-Total-Length": "99"}, ""), 400, "length mismatch")
	e.want(e.do("bob", "MOVE", "/remote.php/dav/uploads/bob/x/.file", map[string]string{"Destination": e.srv.URL + "/s/f"}, ""), 404, "other user's session not visible")
	e.want(e.do("bob", "PROPFIND", up, map[string]string{"Depth": "0"}, ""), 403, "foreign upload area")
	e.want(e.do("alice", "DELETE", up, nil, ""), 204, "abort")
	e.want(e.do("alice", "DELETE", up, nil, ""), 404, "abort again")
	// read-only share: assembly refused
	e.want(e.do("bob", "MKCOL", "/remote.php/dav/uploads/bob/y", nil, ""), 201, "bob MKCOL")
	e.want(e.do("bob", "PUT", "/remote.php/dav/uploads/bob/y/1", nil, "z"), 201, "bob PUT")
	e.want(e.do("bob", "MOVE", "/remote.php/dav/uploads/bob/y/.file", map[string]string{"Destination": e.srv.URL + "/s/z"}, ""), 403, "read-only destination")
}

func TestUploadExpiry(t *testing.T) {
	e := newEnv(t, nil)
	e.want(e.do("alice", "MKCOL", "/dav/uploads/alice/old", nil, ""), 201, "MKCOL")
	e.h.uploads.expire(time.Now().Add(time.Hour))
	e.want(e.do("alice", "PROPFIND", "/dav/uploads/alice/old", map[string]string{"Depth": "0"}, ""), 404, "expired")
}

func TestChunkedUploadReflink(t *testing.T) {
	var st unix.Statfs_t
	if err := unix.Statfs(os.TempDir(), &st); err != nil || uint32(st.Type) != uint32(unix.BTRFS_SUPER_MAGIC) {
		t.Skip("TMPDIR is not on Btrfs")
	}
	e := newEnv(t, nil)
	up := "/dav/uploads/alice/rl"
	e.want(e.do("alice", "MKCOL", up, nil, ""), 201, "MKCOL")
	a, b := strings.Repeat("A", 1<<20), strings.Repeat("B", 12345)
	e.want(e.do("alice", "PUT", up+"/1", nil, a), 201, "PUT 1")
	e.want(e.do("alice", "PUT", up+"/2", nil, b), 201, "PUT 2")
	before := clonedAssemblies.Load()
	e.want(e.do("alice", "MOVE", up+"/.file", map[string]string{"Destination": e.srv.URL + "/s/rl.bin"}, ""), 201, "MOVE")
	if clonedAssemblies.Load() != before+1 {
		t.Fatal("assembly did not use reflink")
	}
	got, _ := os.ReadFile(filepath.Join(e.dir, "rl.bin"))
	if string(got) != a+b {
		t.Fatal("content mismatch")
	}
	r := e.do("alice", "PROPFIND", "/s/rl.bin", map[string]string{"Depth": "0"}, `<?xml version="1.0"?><d:propfind xmlns:d="DAV:" xmlns:oc="http://owncloud.org/ns"><d:prop><oc:checksums/></d:prop></d:propfind>`)
	sh := sha1.Sum([]byte(a + b))
	if !strings.Contains(strings.ToLower(r.body), hex.EncodeToString(sh[:])) {
		t.Fatalf("prehashed checksum missing:\n%s", r.body)
	}
}

func TestRangeDownloads(t *testing.T) {
	e := newEnv(t, nil)
	data := strings.Repeat("0123456789", 1000)
	e.want(e.do("alice", "PUT", "/s/r.txt", nil, data), 201, "PUT")
	r := e.do("alice", "GET", "/s/r.txt", map[string]string{"Range": "bytes=100-199"}, "")
	e.want(r, 206, "range")
	if r.body != data[100:200] || r.hdr.Get("Content-Range") != "bytes 100-199/10000" {
		t.Fatalf("range body/header wrong: %q %q", r.body[:10], r.hdr.Get("Content-Range"))
	}
	r = e.do("alice", "GET", "/s/r.txt", map[string]string{"Range": "bytes=-5"}, "")
	e.want(r, 206, "suffix range")
	if r.body != data[9995:] {
		t.Fatalf("suffix %q", r.body)
	}
	head := e.do("alice", "HEAD", "/s/r.txt", nil, "")
	if head.hdr.Get("Accept-Ranges") != "bytes" {
		t.Fatalf("Accept-Ranges missing: %v", head.hdr)
	}
	etag := head.hdr.Get("ETag")
	r = e.do("alice", "GET", "/s/r.txt", map[string]string{"Range": "bytes=0-9", "If-Range": etag}, "")
	e.want(r, 206, "If-Range match")
	r = e.do("alice", "GET", "/s/r.txt", map[string]string{"Range": "bytes=0-9", "If-Range": `"stale"`}, "")
	e.want(r, 200, "If-Range mismatch returns the full file")
	r = e.do("alice", "GET", "/s/r.txt", map[string]string{"Range": "bytes=0-1,10-11"}, "")
	e.want(r, 206, "multi range")
	if !strings.HasPrefix(r.hdr.Get("Content-Type"), "multipart/byteranges") {
		t.Fatalf("multi-range content type %q", r.hdr.Get("Content-Type"))
	}
	e.want(e.do("alice", "GET", "/s/r.txt", map[string]string{"Range": "bytes=20000-"}, ""), 416, "unsatisfiable")
}
