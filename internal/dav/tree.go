package dav

import (
	"bufio"
	"errors"
	"io"
	"io/fs"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// treeFields are the per-entry fields the tree endpoint can return.
var treeFields = map[string]bool{"path": true, "type": true, "size": true, "mtime": true, "etag": true, "sha1": true, "md5": true, "fileid": true}

// serveTree streams a subtree as NDJSON:
//
//	GET /.dav/tree/{share}/{path}?depth=infinity&fields=path,type,size,mtime,etag&cursor=...
//
// The first line describes the listing, then one line per entry in depth-first
// order (sorted by name), then a final line with "end":true. A missing final line
// means the stream was cut; resume with cursor set to the last path received.
func (h *Handler) serveTree(rq *request) {
	r := rq.r
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		rq.w.Header().Set("Allow", "GET, HEAD")
		http.Error(rq.w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	p := strings.TrimPrefix(r.URL.Path, "/.dav/tree")
	if p == "" {
		p = "/"
	}
	t, ok := h.resolve(rq, p, accessRO)
	if !ok {
		return
	}
	q := r.URL.Query()
	depth := depthInfinity
	if v := q.Get("depth"); v != "" && v != "infinity" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 {
			http.Error(rq.w, "depth must be a positive number or infinity", http.StatusBadRequest)
			return
		}
		depth = n
	}
	fields := map[string]bool{"path": true, "type": true, "size": true, "mtime": true, "etag": true}
	if v := q.Get("fields"); v != "" {
		fields = map[string]bool{"path": true}
		for _, f := range strings.Split(v, ",") {
			f = strings.TrimSpace(f)
			if !treeFields[f] {
				http.Error(rq.w, "unknown field "+strconv.Quote(f), http.StatusBadRequest)
				return
			}
			fields[f] = true
		}
	}

	if t.root {
		h.serveTreeRoot(rq)
		return
	}
	if depth == depthInfinity && !*t.res.share.Cfg.DepthInfinity {
		http.Error(rq.w, "infinite depth is disabled on this share", http.StatusForbidden)
		return
	}
	fi, err := t.res.stat()
	if err != nil {
		h.fsError(rq, err)
		return
	}
	if !fi.IsDir() {
		http.Error(rq.w, "not a collection", http.StatusBadRequest)
		return
	}
	if tok, ok := q["since"]; ok {
		limit := 0
		if v := q.Get("limit"); v != "" {
			n, err := strconv.Atoi(v)
			if err != nil || n < 1 {
				http.Error(rq.w, "limit must be a positive number", http.StatusBadRequest)
				return
			}
			limit = n
		}
		h.serveTreeSince(rq, t, depth, fields, tok[0], limit)
		return
	}
	cursor := q.Get("cursor")
	if cursor != "" {
		cursor = strings.Trim(cursor, "/")
		if t.res.rel != "" {
			cursor = t.res.rel + "/" + cursor
		}
		if _, _, err := splitPath("/x/" + cursor); err != nil {
			http.Error(rq.w, "invalid cursor", http.StatusBadRequest)
			return
		}
	}
	tw := h.startTree(rq, t, depth)
	if tw == nil {
		return
	}
	defer tw.close()

	base := t.res.rel
	maxEntries := h.cfg.Limits.PropfindMaxEntries * 10
	deadline := time.Now().Add(h.cfg.Limits.PropfindMaxDuration.D() * 3)
	count := 0
	last := ""
	truncated := false
	w := newWalker(t.res.share, h.workers)
	err = w.walk(r.Context(), base, depth, cursor, func(rel string, info fs.FileInfo, _ int) error {
		if count >= maxEntries || time.Now().After(deadline) {
			truncated = true
			return errStopWalk
		}
		count++
		relOut := rel
		if base != "" {
			relOut = rel[len(base)+1:]
		}
		last = relOut
		return tw.entry(relOut, rel, info, fields)
	}, func(rel string, err error) error {
		relOut := rel
		if base != "" && rel != base {
			relOut = rel[len(base)+1:]
		} else if rel == base {
			relOut = ""
		}
		tw.line = tw.line[:0]
		tw.line = append(tw.line, `{"p":`...)
		tw.line = appendJSONString(tw.line, relOut+"/")
		tw.line = append(tw.line, `,"error":`...)
		tw.line = strconv.AppendInt(tw.line, int64(fsErrStatus(err)), 10)
		tw.line = append(tw.line, "}\n"...)
		_, werr := tw.bw.Write(tw.line)
		return werr
	})
	if err != nil {
		if errors.Is(err, errBadCursor) {
			tw.bw.WriteString(`{"end":false,"error":"invalid cursor"}` + "\n")
		}
		return // client gone; no end line tells it the stream is incomplete
	}
	line := tw.line[:0]
	if truncated {
		line = append(line, `{"end":false,"truncated":true,"count":`...)
		line = strconv.AppendInt(line, int64(count), 10)
		line = append(line, `,"cursor":`...)
		line = appendJSONString(line, last)
	} else {
		line = append(line, `{"end":true,"count":`...)
		line = strconv.AppendInt(line, int64(count), 10)
	}
	line = append(line, "}\n"...)
	tw.bw.Write(line)
}

// treeWriter writes NDJSON tree lines.
type treeWriter struct {
	h         *Handler
	share     *Share
	out       io.Writer
	bw        *bufio.Writer
	closeFn   func() error
	release   func()
	line      []byte
	lastFlush time.Time
}

// startTree takes a tree slot, writes the response header and the first line.
// It returns nil after writing an error response (or for HEAD).
func (h *Handler) startTree(rq *request, t target, depth int) *treeWriter {
	user := "anon"
	if !rq.p.IsAnonymous() {
		user = rq.p.Name
	}
	release, ok := h.treeSlot(user)
	if !ok {
		rq.w.Header().Set("Retry-After", "5")
		http.Error(rq.w, "too many concurrent tree listings", http.StatusTooManyRequests)
		return nil
	}
	rq.w.Header().Set("Content-Type", "application/x-ndjson")
	rq.w.Header().Set("Cache-Control", "no-store")
	if rq.r.Method == http.MethodHead {
		rq.w.WriteHeader(http.StatusOK)
		release()
		return nil
	}
	out, closeFn := h.compressedWriter(rq)
	rq.w.WriteHeader(http.StatusOK)
	tw := &treeWriter{h: h, share: t.res.share, out: out, bw: bufio.NewWriterSize(out, 64<<10), closeFn: closeFn, release: release, lastFlush: time.Now()}
	line := append(tw.line[:0], `{"v":1,"root":`...)
	line = appendJSONString(line, t.res.href(true))
	line = append(line, `,"depth":`...)
	if depth == depthInfinity {
		line = append(line, `"infinity"`...)
	} else {
		line = strconv.AppendInt(line, int64(depth), 10)
	}
	line = append(line, "}\n"...)
	tw.line = line
	tw.bw.Write(line)
	return tw
}

func (tw *treeWriter) close() {
	tw.bw.Flush()
	tw.closeFn()
	tw.release()
}

func (tw *treeWriter) emit() error {
	if _, err := tw.bw.Write(tw.line); err != nil {
		return err
	}
	if time.Since(tw.lastFlush) > 100*time.Millisecond {
		tw.lastFlush = time.Now()
		if err := tw.bw.Flush(); err != nil {
			return err
		}
		flush(tw.out)
	}
	return nil
}

// entry writes one entry line. relOut is relative to the listed collection,
// rel to the share.
func (tw *treeWriter) entry(relOut, rel string, info fs.FileInfo, fields map[string]bool) error {
	line := tw.line[:0]
	line = append(line, `{"p":`...)
	if info.IsDir() {
		line = appendJSONString(line, relOut+"/")
	} else {
		line = appendJSONString(line, relOut)
	}
	if fields["type"] {
		if info.IsDir() {
			line = append(line, `,"t":"d"`...)
		} else {
			line = append(line, `,"t":"f"`...)
		}
	}
	if fields["size"] && !info.IsDir() {
		line = append(line, `,"s":`...)
		line = strconv.AppendInt(line, info.Size(), 10)
	}
	if fields["mtime"] {
		mt := info.ModTime()
		line = append(line, `,"m":`...)
		line = strconv.AppendInt(line, mt.Unix(), 10)
		if ns := mt.Nanosecond(); ns != 0 {
			line = append(line, `,"mn":`...)
			line = strconv.AppendInt(line, int64(ns), 10)
		}
	}
	if fields["etag"] {
		line = append(line, `,"e":`...)
		line = appendJSONString(line, etagFor(info))
	}
	if fields["fileid"] {
		line = append(line, `,"id":`...)
		line = strconv.AppendUint(line, inode(info), 10)
	}
	if (fields["sha1"] || fields["md5"]) && !info.IsDir() {
		if cs, _ := tw.h.store.GetChecksum(tw.share.Name, rel, info.Size(), info.ModTime().UnixNano()); cs != nil {
			if fields["sha1"] && cs.SHA1 != "" {
				line = append(line, `,"sha1":"`...)
				line = append(line, cs.SHA1...)
				line = append(line, '"')
			}
			if fields["md5"] && cs.MD5 != "" {
				line = append(line, `,"md5":"`...)
				line = append(line, cs.MD5...)
				line = append(line, '"')
			}
		}
	}
	line = append(line, "}\n"...)
	tw.line = line
	return tw.emit()
}

// deleted writes a deletion line for since= listings.
func (tw *treeWriter) deleted(relOut string, dir bool) error {
	line := tw.line[:0]
	line = append(line, `{"p":`...)
	if dir {
		line = appendJSONString(line, relOut+"/")
	} else {
		line = appendJSONString(line, relOut)
	}
	line = append(line, `,"deleted":true}`+"\n"...)
	tw.line = line
	return tw.emit()
}

// endSince writes the final line of a since= listing.
func (tw *treeWriter) endSince(count int, token string, more bool) {
	line := tw.line[:0]
	line = append(line, `{"end":true,"count":`...)
	line = strconv.AppendInt(line, int64(count), 10)
	line = append(line, `,"token":`...)
	line = appendJSONString(line, token)
	if more {
		line = append(line, `,"more":true`...)
	}
	line = append(line, "}\n"...)
	tw.bw.Write(line)
}

func (h *Handler) serveTreeRoot(rq *request) {
	rq.w.Header().Set("Content-Type", "application/x-ndjson")
	rq.w.WriteHeader(http.StatusOK)
	if rq.r.Method == http.MethodHead {
		return
	}
	bw := bufio.NewWriter(rq.w)
	defer bw.Flush()
	bw.WriteString(`{"v":1,"root":"/","depth":1}` + "\n")
	n := 0
	for _, s := range h.visibleShares(rq.p) {
		var line []byte
		line = append(line, `{"p":`...)
		line = appendJSONString(line, s.Name+"/")
		line = append(line, `,"t":"d"}`+"\n"...)
		bw.Write(line)
		n++
	}
	bw.WriteString(`{"end":true,"count":` + strconv.Itoa(n) + "}\n")
}

// appendJSONString appends s as a JSON string literal. Invalid UTF-8 is replaced with U+FFFD.
func appendJSONString(dst []byte, s string) []byte {
	const hex = "0123456789abcdef"
	dst = append(dst, '"')
	for i := 0; i < len(s); {
		c := s[i]
		if c < utf8.RuneSelf {
			switch {
			case c == '"' || c == '\\':
				dst = append(dst, '\\', c)
			case c == '\n':
				dst = append(dst, '\\', 'n')
			case c == '\r':
				dst = append(dst, '\\', 'r')
			case c == '\t':
				dst = append(dst, '\\', 't')
			case c < 0x20 || c == 0x7f:
				dst = append(dst, '\\', 'u', '0', '0', hex[c>>4], hex[c&0xf])
			default:
				dst = append(dst, c)
			}
			i++
			continue
		}
		r, size := utf8.DecodeRuneInString(s[i:])
		if r == utf8.RuneError && size == 1 {
			dst = append(dst, `\ufffd`...)
		} else if r == 0x2028 || r == 0x2029 {
			dst = append(dst, '\\', 'u', '2', '0', '2', hex[r&0xf])
		} else {
			dst = append(dst, s[i:i+size]...)
		}
		i += size
	}
	return append(dst, '"')
}
