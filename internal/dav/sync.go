package dav

// Sync tokens: RFC 6578 sync-collection REPORT and the tree endpoint's since=.
//
// The change index (store/sync.go) remembers the ETag of every path it has seen.
// Each sync request first rescans the requested subtree with the parallel
// walker and records what changed, so changes made outside WebDAV Turbo (SMB,
// File Station, Synology Drive, ...) are found as well. Only the changes are
// then sent, which keeps repeated syncs of large trees small on slow links.

import (
	"context"
	"errors"
	"fmt"
	"hash/maphash"
	"io/fs"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/alirz1/webdavturbo/internal/store"
)

const (
	syncTokenPrefix    = "http://webdavturbo.invalid/sync/"
	tombstoneRetention = 30 * 24 * time.Hour
	syncBatch          = 4096
)

// syncToken formats a token as a URI (RFC 6578 requires one).
func syncToken(epoch string, seq uint64) string {
	return syncTokenPrefix + epoch + "/" + strconv.FormatUint(seq, 10)
}

var errBadToken = errors.New("invalid sync token")

// parseSyncToken checks a token against the share's index. An empty token means
// an initial sync and returns ok with initial=true.
func parseSyncToken(tok string, m store.SyncMeta) (seq uint64, initial bool, err error) {
	tok = strings.TrimSpace(tok)
	if tok == "" {
		return 0, true, nil
	}
	rest, ok := strings.CutPrefix(tok, syncTokenPrefix)
	if !ok {
		return 0, false, errBadToken
	}
	epoch, n, ok := strings.Cut(rest, "/")
	if !ok || epoch != m.Epoch {
		return 0, false, errBadToken
	}
	seq, err = strconv.ParseUint(n, 10, 64)
	if err != nil || seq > m.Last || seq+1 < m.Floor {
		return 0, false, errBadToken
	}
	return seq, false, nil
}

// shareSync serializes scans of one share.
type shareSync struct {
	mu     sync.Mutex
	purged time.Time
}

func (h *Handler) syncLock(name string) *shareSync {
	h.syncMu.Lock()
	defer h.syncMu.Unlock()
	if h.syncs == nil {
		h.syncs = map[string]*shareSync{}
	}
	s := h.syncs[name]
	if s == nil {
		s = &shareSync{}
		h.syncs[name] = s
	}
	return s
}

// relDepth returns how deep rel lies below start (1 for direct children).
func relDepth(start, rel string) int {
	if start != "" {
		rel = rel[len(start)+1:]
	}
	return strings.Count(rel, "/") + 1
}

// syncScan rescans the subtree at start (maxDepth 1 or depthInfinity), records
// changes in the index and returns the index state afterwards.
func (h *Handler) syncScan(ctx context.Context, s *Share, start string, maxDepth int) (store.SyncMeta, error) {
	ss := h.syncLock(s.Name)
	ss.mu.Lock()
	defer ss.mu.Unlock()
	if time.Since(ss.purged) > time.Hour {
		ss.purged = time.Now()
		if err := h.store.SyncPurge(s.Name, time.Now().Add(-tombstoneRetention)); err != nil {
			return store.SyncMeta{}, err
		}
	}
	if _, err := h.store.SyncMeta(s.Name); err != nil {
		return store.SyncMeta{}, err
	}

	type item struct {
		rel  string
		etag string
		dir  bool
	}
	seed := maphash.MakeSeed()
	seen := map[uint64]struct{}{}
	var failed []string // directories that could not be read: keep their entries
	var ups []store.SyncUpdate
	batch := make([]item, 0, syncBatch)
	now := time.Now()

	apply := func(force bool) error {
		if len(ups) == 0 || (!force && len(ups) < 10*syncBatch) {
			return nil
		}
		_, err := h.store.SyncApply(s.Name, ups, now)
		ups = ups[:0]
		return err
	}
	compare := func() error {
		err := h.store.SyncView(s.Name, func(get func(string) (store.SyncEntry, bool)) error {
			for _, it := range batch {
				e, ok := get(it.rel)
				if !ok || e.Deleted || e.ETag != it.etag || e.Dir != it.dir {
					ups = append(ups, store.SyncUpdate{Rel: it.rel, Dir: it.dir, ETag: it.etag})
				}
			}
			return nil
		})
		batch = batch[:0]
		if err != nil {
			return err
		}
		return apply(false)
	}

	w := newWalker(s, h.workers)
	err := w.walk(ctx, start, maxDepth, "", func(rel string, info fs.FileInfo, _ int) error {
		seen[maphash.String(seed, rel)] = struct{}{}
		batch = append(batch, item{rel, etagFor(info), info.IsDir()})
		if len(batch) == syncBatch {
			return compare()
		}
		return nil
	}, func(rel string, err error) error {
		failed = append(failed, rel)
		return nil
	})
	if err != nil {
		return store.SyncMeta{}, err // incomplete scan: record nothing as deleted
	}
	if err := compare(); err != nil {
		return store.SyncMeta{}, err
	}

	inFailed := func(rel string) bool {
		for _, f := range failed {
			if f == "" || rel == f || strings.HasPrefix(rel, f+"/") {
				return true
			}
		}
		return false
	}
	err = h.store.SyncLive(s.Name, start, func(rel string, e store.SyncEntry) error {
		if rel == start {
			return nil
		}
		if maxDepth != depthInfinity && relDepth(start, rel) > maxDepth {
			return nil
		}
		if _, ok := seen[maphash.String(seed, rel)]; ok || inFailed(rel) {
			return nil
		}
		ups = append(ups, store.SyncUpdate{Rel: rel, Dir: e.Dir, Deleted: true})
		return nil
	})
	if err != nil {
		return store.SyncMeta{}, err
	}
	if err := apply(true); err != nil {
		return store.SyncMeta{}, err
	}
	return h.store.SyncMeta(s.Name)
}

// syncChange is one reported change.
type syncChange struct {
	rel     string
	deleted bool
	dir     bool
	seq     uint64
}

// syncChanges lists changes below start after seq, in sequence order. limit 0
// means no limit; more reports whether changes were left out.
func (h *Handler) syncChanges(s *Share, start string, maxDepth int, after, upTo uint64, initial bool, limit int, fn func(syncChange) error) (last uint64, more bool, err error) {
	last = upTo
	n := 0
	err = h.store.SyncChanges(s.Name, after, upTo, func(rel string, e store.SyncEntry) error {
		if rel == start || !(start == "" || strings.HasPrefix(rel, start+"/")) {
			return nil
		}
		if maxDepth != depthInfinity && relDepth(start, rel) > maxDepth {
			return nil
		}
		if e.Deleted && initial {
			return nil
		}
		if limit > 0 && n == limit {
			more = true
			return store.ErrStop
		}
		n++
		last = e.Seq
		return fn(syncChange{rel: rel, deleted: e.Deleted, dir: e.Dir, seq: e.Seq})
	})
	if !more {
		last = upTo
	}
	return last, more, err
}

// ---- REPORT sync-collection ----

type syncReq struct {
	token string
	level int
	limit int
	props *propfindReq
}

func parseSyncCollection(body []byte) (*syncReq, error) {
	if body == nil {
		return nil, errXML
	}
	if err := checkNamespaces(body); err != nil {
		return nil, err
	}
	d := newDecoder(body)
	root, err := rootElement(d)
	if err != nil {
		return nil, err
	}
	if root.Name.Space != nsDAV || root.Name.Local != "sync-collection" {
		return nil, errUnsupportedReport
	}
	req := &syncReq{props: &propfindReq{}}
	haveToken, haveLevel := false, false
	for {
		el, err := nextStart(d)
		if err != nil {
			return nil, errXML
		}
		if el == nil {
			break
		}
		if el.Name.Space != nsDAV {
			if err := d.Skip(); err != nil {
				return nil, errXML
			}
			continue
		}
		switch el.Name.Local {
		case "sync-token":
			haveToken = true
			if req.token, err = textContent(d); err != nil {
				return nil, errXML
			}
		case "sync-level":
			v, err := textContent(d)
			if err != nil {
				return nil, errXML
			}
			haveLevel = true
			switch strings.TrimSpace(v) {
			case "1":
				req.level = 1
			case "infinite":
				req.level = depthInfinity
			default:
				return nil, errXML
			}
		case "limit":
			for {
				c, err := nextStart(d)
				if err != nil {
					return nil, errXML
				}
				if c == nil {
					break
				}
				if c.Name.Space == nsDAV && c.Name.Local == "nresults" {
					v, err := textContent(d)
					if err != nil {
						return nil, errXML
					}
					n, err := strconv.Atoi(strings.TrimSpace(v))
					if err != nil || n < 1 {
						return nil, errXML
					}
					req.limit = n
				} else if err := d.Skip(); err != nil {
					return nil, errXML
				}
			}
		case "prop":
			for {
				p, err := nextStart(d)
				if err != nil {
					return nil, errXML
				}
				if p == nil {
					break
				}
				req.props.props = append(req.props.props, pname{p.Name.Space, p.Name.Local})
				if err := d.Skip(); err != nil {
					return nil, errXML
				}
			}
		default:
			if err := d.Skip(); err != nil {
				return nil, errXML
			}
		}
	}
	if !haveToken || !haveLevel {
		return nil, errXML
	}
	if len(req.props.props) == 0 {
		req.props.props = []pname{pETag}
	}
	return req, nil
}

var errUnsupportedReport = errors.New("unsupported report")

func (h *Handler) serveReport(rq *request) {
	r := rq.r
	t, ok := h.resolve(rq, r.URL.Path, accessRO)
	if !ok {
		return
	}
	body, err := readBody(r.Body, int64(h.cfg.Limits.MaxXMLBody))
	if err != nil {
		http.Error(rq.w, err.Error(), http.StatusRequestEntityTooLarge)
		return
	}
	req, err := parseSyncCollection(body)
	if errors.Is(err, errUnsupportedReport) {
		davError(rq.w, http.StatusForbidden, "<D:supported-report/>")
		return
	}
	if err != nil {
		http.Error(rq.w, "malformed REPORT body", http.StatusBadRequest)
		return
	}
	if d := r.Header.Get("Depth"); d != "" && d != "0" {
		http.Error(rq.w, "sync-collection requires Depth: 0", http.StatusBadRequest)
		return
	}
	if t.root {
		davError(rq.w, http.StatusForbidden, "<D:supported-report/>")
		return
	}
	fi, err := t.res.stat()
	if err != nil {
		h.fsError(rq, err)
		return
	}
	if !fi.IsDir() {
		davError(rq.w, http.StatusForbidden, "<D:supported-report/>")
		return
	}
	if req.level == depthInfinity && !*t.res.share.Cfg.DepthInfinity {
		davError(rq.w, http.StatusForbidden, "<D:propfind-finite-depth/>")
		return
	}
	s := t.res.share
	m, err := h.store.SyncMeta(s.Name)
	if err != nil {
		h.fsError(rq, err)
		return
	}
	after, initial, err := parseSyncToken(req.token, m)
	if err != nil {
		davError(rq.w, http.StatusForbidden, "<D:valid-sync-token/>")
		return
	}
	m, err = h.syncScan(r.Context(), s, t.res.rel, req.level)
	if err != nil {
		if r.Context().Err() == nil {
			h.fsError(rq, err)
		}
		return
	}

	rq.w.Header().Set("Content-Type", `application/xml; charset="utf-8"`)
	out, closeFn := h.compressedWriter(rq)
	rq.w.WriteHeader(http.StatusMultiStatus)
	ms := newMSWriter(out)
	defer closeFn()
	last, more, err := h.syncChanges(s, t.res.rel, req.level, after, m.Last, initial, req.limit, func(c syncChange) error {
		res := resource{s, c.rel, t.res.prefix}
		if c.deleted {
			return ms.status(res.href(c.dir), http.StatusNotFound, "", "")
		}
		info, err := res.stat()
		if err != nil {
			return ms.status(res.href(c.dir), http.StatusNotFound, "", "")
		}
		return ms.response(res.href(info.IsDir()), propsFor(&propCtx{h: h, res: res, fi: info}, req.props))
	})
	if err != nil {
		return // write failed; the missing sync-token tells the client
	}
	if more {
		ms.status(t.res.href(true), http.StatusInsufficientStorage, "<D:number-of-matches-within-limits/>", "")
	}
	ms.write("<D:sync-token>" + xmlEsc(syncToken(m.Epoch, last)) + "</D:sync-token>\n")
	ms.end()
}

// ---- tree endpoint: since= ----

// serveTreeSince streams the changes below t since a token as NDJSON. Deleted
// paths are lines with "deleted":true. The end line carries the next token.
func (h *Handler) serveTreeSince(rq *request, t target, depth int, fields map[string]bool, tok string, limit int) {
	r := rq.r
	s := t.res.share
	m, err := h.store.SyncMeta(s.Name)
	if err != nil {
		h.fsError(rq, err)
		return
	}
	after, initial, err := parseSyncToken(tok, m)
	if err != nil {
		rq.w.Header().Set("Content-Type", "application/json")
		rq.w.WriteHeader(http.StatusGone)
		fmt.Fprintln(rq.w, `{"error":"invalid or expired token; list the tree again without since"}`)
		return
	}
	scanDepth := depthInfinity
	if depth == 1 {
		scanDepth = 1
	}
	m, err = h.syncScan(r.Context(), s, t.res.rel, scanDepth)
	if err != nil {
		if r.Context().Err() == nil {
			h.fsError(rq, err)
		}
		return
	}
	tw := h.startTree(rq, t, depth)
	if tw == nil {
		return
	}
	defer tw.close()
	base := t.res.rel
	count := 0
	last, more, err := h.syncChanges(s, base, scanDepth, after, m.Last, initial, limit, func(c syncChange) error {
		if depth != depthInfinity && depth > 1 && relDepth(base, c.rel) > depth {
			return nil
		}
		relOut := c.rel
		if base != "" {
			relOut = c.rel[len(base)+1:]
		}
		count++
		if c.deleted {
			return tw.deleted(relOut, c.dir)
		}
		info, err := resource{share: s, rel: c.rel}.stat()
		if err != nil {
			return tw.deleted(relOut, c.dir)
		}
		return tw.entry(relOut, c.rel, info, fields)
	})
	if err != nil {
		return
	}
	tw.endSince(count, syncToken(m.Epoch, last), more)
}
