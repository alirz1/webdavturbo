package dav

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"slices"
	"sort"
	"strings"
	"time"
)

// msWriter streams a 207 Multi-Status body.
type msWriter struct {
	bw      *bufio.Writer
	under   io.Writer
	pending int
	last    time.Time
}

func newMSWriter(w io.Writer) *msWriter {
	m := &msWriter{bw: bufio.NewWriterSize(w, 64<<10), under: w, last: time.Now()}
	m.bw.WriteString(`<?xml version="1.0" encoding="utf-8"?>` + "\n" + `<D:multistatus xmlns:D="DAV:" xmlns:oc="` + nsOC + `">` + "\n")
	return m
}

// propstat groups properties by status.
type propstat struct {
	status int
	props  []propValue
	empty  bool // render names only (propname, or failed props)
}

var (
	status200 = "HTTP/1.1 200 OK"
	status404 = "HTTP/1.1 404 Not Found"
)

func statusLine(code int) string {
	switch code {
	case http.StatusOK:
		return status200
	case http.StatusNotFound:
		return status404
	}
	return fmt.Sprintf("HTTP/1.1 %d %s", code, http.StatusText(code))
}

func (m *msWriter) response(href string, pss []propstat) error {
	var b strings.Builder
	b.WriteString("<D:response><D:href>")
	xmlEscape(&b, href)
	b.WriteString("</D:href>")
	for _, ps := range pss {
		if len(ps.props) == 0 {
			continue
		}
		b.WriteString("<D:propstat><D:prop>")
		for _, p := range ps.props {
			renderProp(&b, p.name, p.inner, ps.empty)
		}
		b.WriteString("</D:prop><D:status>")
		b.WriteString(statusLine(ps.status))
		b.WriteString("</D:status></D:propstat>")
	}
	b.WriteString("</D:response>\n")
	return m.write(b.String())
}

// status writes a response with a status instead of properties.
func (m *msWriter) status(href string, code int, errXML, desc string) error {
	var b strings.Builder
	b.WriteString("<D:response><D:href>")
	xmlEscape(&b, href)
	b.WriteString("</D:href><D:status>")
	b.WriteString(statusLine(code))
	b.WriteString("</D:status>")
	if errXML != "" {
		b.WriteString("<D:error>")
		b.WriteString(errXML)
		b.WriteString("</D:error>")
	}
	if desc != "" {
		b.WriteString("<D:responsedescription>")
		xmlEscape(&b, desc)
		b.WriteString("</D:responsedescription>")
	}
	b.WriteString("</D:response>\n")
	return m.write(b.String())
}

func (m *msWriter) write(s string) error {
	if _, err := m.bw.WriteString(s); err != nil {
		return err
	}
	m.pending++
	if m.pending >= 256 || time.Since(m.last) > 50*time.Millisecond {
		return m.flush()
	}
	return nil
}

func (m *msWriter) flush() error {
	m.pending = 0
	m.last = time.Now()
	if err := m.bw.Flush(); err != nil {
		return err
	}
	flush(m.under)
	return nil
}

func (m *msWriter) end() error {
	m.bw.WriteString("</D:multistatus>\n")
	return m.bw.Flush()
}

// parseDepth parses the Depth header. def is used when absent.
func parseDepth(v string, def int) (int, bool) {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "":
		return def, true
	case "0":
		return 0, true
	case "1":
		return 1, true
	case "infinity":
		return depthInfinity, true
	}
	return 0, false
}

// propsFor computes the propstats for one resource.
func propsFor(c *propCtx, req *propfindReq) []propstat {
	if req.propname {
		var ps []propValue
		for _, n := range c.names(false) {
			ps = append(ps, propValue{name: n})
		}
		return []propstat{{status: http.StatusOK, props: ps, empty: true}}
	}
	var ok, missing []propValue
	if req.allprop {
		// Render each property once (names() would compute them all twice).
		ok = make([]propValue, 0, len(allpropNames)+len(req.props))
		for _, n := range allpropNames {
			if v, found := c.get(n); found {
				ok = append(ok, propValue{name: n, inner: v})
			}
		}
		if dead := c.deadProps(); len(dead) > 0 {
			keys := make([]string, 0, len(dead))
			for k := range dead {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				ok = append(ok, propValue{name: parseClark(k), inner: dead[k]})
			}
		}
		for _, n := range req.props { // DAV:include
			if slices.ContainsFunc(ok, func(p propValue) bool { return p.name == n }) {
				continue
			}
			if v, found := c.get(n); found {
				ok = append(ok, propValue{name: n, inner: v})
			}
		}
	} else {
		for _, n := range req.props {
			if v, found := c.get(n); found {
				ok = append(ok, propValue{name: n, inner: v})
			} else {
				missing = append(missing, propValue{name: n})
			}
		}
	}
	return []propstat{{status: http.StatusOK, props: ok}, {status: http.StatusNotFound, props: missing, empty: true}}
}

func (h *Handler) servePropfind(rq *request) {
	r := rq.r
	depth, ok := parseDepth(r.Header.Get("Depth"), depthInfinity)
	if !ok {
		http.Error(rq.w, "invalid Depth header", http.StatusBadRequest)
		return
	}
	t, ok := h.resolve(rq, r.URL.Path, accessRO)
	if !ok {
		return
	}
	body, err := readBody(r.Body, int64(h.cfg.Limits.MaxXMLBody))
	if err != nil {
		http.Error(rq.w, err.Error(), http.StatusRequestEntityTooLarge)
		return
	}
	req, err := parsePropfind(body)
	if err != nil {
		http.Error(rq.w, "malformed PROPFIND body", http.StatusBadRequest)
		return
	}
	if depth == depthInfinity && !t.root && !*t.res.share.Cfg.DepthInfinity {
		davError(rq.w, http.StatusForbidden, "<D:propfind-finite-depth/>")
		return
	}

	var fi fs.FileInfo
	if !t.root {
		fi, err = t.res.stat()
		if err != nil {
			h.fsError(rq, err)
			return
		}
	}

	rq.w.Header().Set("Content-Type", `application/xml; charset="utf-8"`)
	var out io.Writer = rq.w
	closeFn := func() error { return nil }
	if depth != 0 {
		out, closeFn = h.compressedWriter(rq)
	}
	rq.w.WriteHeader(http.StatusMultiStatus)
	ms := newMSWriter(out)
	defer func() {
		ms.end()
		closeFn()
	}()

	if t.root {
		c := &propCtx{h: h, root: true, fi: rootInfo{}}
		if err := ms.response(escapePath(rq.base+"/", true), propsFor(c, req)); err != nil {
			return
		}
		if depth == 0 {
			return
		}
		for _, s := range h.visibleShares(rq.p) {
			res := resource{share: s, prefix: rq.base}
			sfi, err := res.stat()
			if err != nil {
				ms.status(res.href(true), http.StatusNotFound, "", "")
				continue
			}
			if err := ms.response(res.href(true), propsFor(&propCtx{h: h, res: res, fi: sfi}, req)); err != nil {
				return
			}
		}
		return
	}

	if err := ms.response(t.res.href(fi.IsDir()), propsFor(&propCtx{h: h, res: t.res, fi: fi}, req)); err != nil {
		return
	}
	if depth == 0 || !fi.IsDir() {
		return
	}
	maxEntries := h.cfg.Limits.PropfindMaxEntries
	deadline := time.Now().Add(h.cfg.Limits.PropfindMaxDuration.D())
	count := 0
	truncated := false
	var lastRel string
	w := newWalker(t.res.share, h.workers)
	walkErr := w.walk(r.Context(), t.res.rel, depth, "", func(rel string, info fs.FileInfo, _ int) error {
		if count >= maxEntries || time.Now().After(deadline) {
			truncated = true
			return errStopWalk
		}
		count++
		lastRel = rel
		res := resource{t.res.share, rel, t.res.prefix}
		return ms.response(res.href(info.IsDir()), propsFor(&propCtx{h: h, res: res, fi: info}, req))
	}, func(rel string, err error) error {
		if rel == t.res.rel {
			return nil
		}
		res := resource{t.res.share, rel, t.res.prefix}
		return ms.status(res.href(true), fsErrStatus(err), "", "")
	})
	if walkErr != nil && !errors.Is(walkErr, errStopWalk) {
		return // client went away or write failed
	}
	if truncated {
		ms.status(t.res.href(true), http.StatusInsufficientStorage, "<D:number-of-matches-within-limits/>",
			"listing truncated after "+fmt.Sprint(count)+" entries; continue with the tree endpoint cursor "+lastRel)
	}
}

// rootInfo is a FileInfo for the virtual server root.
type rootInfo struct{}

func (rootInfo) Name() string       { return "" }
func (rootInfo) Size() int64        { return 0 }
func (rootInfo) Mode() fs.FileMode  { return fs.ModeDir | 0o555 }
func (rootInfo) ModTime() time.Time { return startTime }
func (rootInfo) IsDir() bool        { return true }
func (rootInfo) Sys() any           { return nil }

var startTime = time.Now()
