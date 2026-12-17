package dav

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
)

var tokenRe = regexp.MustCompile(`<D:sync-token>([^<]+)</D:sync-token>`)
var hrefStatusRe = regexp.MustCompile(`<D:response><D:href>([^<]+)</D:href>(<D:status>HTTP/1.1 404)?`)

func syncReport(e *env, path, token, level string, limit int) (string, map[string]bool, resp) {
	e.t.Helper()
	lim := ""
	if limit > 0 {
		lim = fmt.Sprintf("<D:limit><D:nresults>%d</D:nresults></D:limit>", limit)
	}
	body := `<?xml version="1.0" encoding="utf-8"?><D:sync-collection xmlns:D="DAV:"><D:sync-token>` + token +
		`</D:sync-token><D:sync-level>` + level + `</D:sync-level>` + lim + `<D:prop><D:getetag/></D:prop></D:sync-collection>`
	r := e.do("alice", "REPORT", path, nil, body)
	if r.code != 207 {
		return "", nil, r
	}
	m := tokenRe.FindStringSubmatch(r.body)
	if m == nil {
		e.t.Fatalf("no sync-token in:\n%s", r.body)
	}
	got := map[string]bool{} // href -> deleted
	for _, x := range hrefStatusRe.FindAllStringSubmatch(r.body, -1) {
		got[x[1]] = x[2] != ""
	}
	return m[1], got, r
}

func keys(m map[string]bool) []string {
	var out []string
	for k, v := range m {
		if v {
			k += " (deleted)"
		}
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func TestSyncCollection(t *testing.T) {
	e := newEnv(t, nil)
	e.want(e.do("alice", "MKCOL", "/s/d", nil, ""), 201, "MKCOL")
	e.want(e.do("alice", "PUT", "/s/d/a.txt", nil, "a"), 201, "PUT")
	e.want(e.do("alice", "PUT", "/s/b.txt", nil, "b"), 201, "PUT")

	tok, got, r := syncReport(e, "/s/", "", "infinite", 0)
	if r.code != 0 && r.code != 207 {
		t.Fatalf("initial sync: %d %s", r.code, r.body)
	}
	want := []string{"/s/b.txt", "/s/d/", "/s/d/a.txt"}
	if fmt.Sprint(keys(got)) != fmt.Sprint(want) {
		t.Fatalf("initial sync got %v want %v", keys(got), want)
	}
	// no changes
	tok2, got, _ := syncReport(e, "/s/", tok, "infinite", 0)
	if len(got) != 0 {
		t.Fatalf("expected no changes, got %v", keys(got))
	}
	// changes made outside the server are found too
	os.WriteFile(filepath.Join(e.dir, "d", "a.txt"), []byte("changed!"), 0o644)
	os.Remove(filepath.Join(e.dir, "b.txt"))
	os.WriteFile(filepath.Join(e.dir, "new.txt"), []byte("n"), 0o644)
	tok3, got, _ := syncReport(e, "/s/", tok2, "infinite", 0)
	want = []string{"/s/b.txt (deleted)", "/s/d/a.txt", "/s/new.txt"}
	if fmt.Sprint(keys(got)) != fmt.Sprint(want) {
		t.Fatalf("delta got %v want %v", keys(got), want)
	}
	// sync-level 1 on a subcollection
	e.want(e.do("alice", "PUT", "/s/d/c.txt", nil, "c"), 201, "PUT")
	_, got, _ = syncReport(e, "/s/d/", tok3, "1", 0)
	if fmt.Sprint(keys(got)) != "[/s/d/c.txt]" {
		t.Fatalf("level 1 got %v", keys(got))
	}
	// invalid tokens
	_, _, r = syncReport(e, "/s/", "http://webdavturbo.invalid/sync/bogus/1", "infinite", 0)
	e.want(r, 403, "bad token")
	if !strings.Contains(r.body, "valid-sync-token") {
		t.Fatalf("missing precondition: %s", r.body)
	}
	// sync-token live property
	pr := e.do("alice", "PROPFIND", "/s/", map[string]string{"Depth": "0"}, `<?xml version="1.0"?><D:propfind xmlns:D="DAV:"><D:prop><D:sync-token/><D:supported-report-set/></D:prop></D:propfind>`)
	if !strings.Contains(pr.body, "http://webdavturbo.invalid/sync/") || !strings.Contains(pr.body, "<D:sync-collection/>") {
		t.Fatalf("sync props missing:\n%s", pr.body)
	}
	// unsupported report
	r = e.do("alice", "REPORT", "/s/", nil, `<?xml version="1.0"?><D:expand-property xmlns:D="DAV:"/>`)
	e.want(r, 403, "unsupported report")
}

func TestSyncCollectionLimit(t *testing.T) {
	e := newEnv(t, nil)
	for i := 0; i < 5; i++ {
		e.want(e.do("alice", "PUT", fmt.Sprintf("/s/f%d", i), nil, "x"), 201, "PUT")
	}
	seen := map[string]bool{}
	tok := ""
	for round := 0; round < 4; round++ {
		next, got, r := syncReport(e, "/s/", tok, "infinite", 2)
		if r.code != 0 && r.code != 207 {
			t.Fatalf("round %d: %d", round, r.code)
		}
		for k := range got {
			if k != "/s/" {
				seen[k] = true
			}
		}
		tok = next
	}
	if len(seen) != 5 {
		t.Fatalf("paged sync saw %v", keys(seen))
	}
}

func TestTreeSince(t *testing.T) {
	e := newEnv(t, nil)
	e.want(e.do("alice", "PUT", "/s/a.txt", nil, "a"), 201, "PUT")
	e.want(e.do("alice", "MKCOL", "/s/sub", nil, ""), 201, "MKCOL")
	lines := func(q string) []map[string]any {
		r := e.do("alice", "GET", "/.dav/tree/s/"+q, nil, "")
		e.want(r, 200, "tree "+q)
		var out []map[string]any
		sc := bufio.NewScanner(strings.NewReader(r.body))
		for sc.Scan() {
			var m map[string]any
			if err := json.Unmarshal(sc.Bytes(), &m); err != nil {
				t.Fatalf("bad line %q", sc.Text())
			}
			out = append(out, m)
		}
		return out
	}
	ls := lines("?since=")
	end := ls[len(ls)-1]
	if end["end"] != true || end["count"].(float64) != 2 {
		t.Fatalf("initial since: %v", ls)
	}
	tok := end["token"].(string)
	os.Remove(filepath.Join(e.dir, "a.txt"))
	os.WriteFile(filepath.Join(e.dir, "sub", "z"), []byte("zz"), 0o644)
	ls = lines("?since=" + tok + "&fields=size")
	// sub/ itself changed too: its mtime moved when z was created
	if len(ls) != 5 {
		t.Fatalf("delta lines: %v", ls)
	}
	var del, add bool
	for _, l := range ls[1:4] {
		if l["p"] == "a.txt" && l["deleted"] == true {
			del = true
		}
		if l["p"] == "sub/z" && l["s"].(float64) == 2 {
			add = true
		}
	}
	if !del || !add {
		t.Fatalf("delta content: %v", ls)
	}
	r := e.do("alice", "GET", "/.dav/tree/s/?since=garbage", nil, "")
	e.want(r, 410, "expired token")
}
