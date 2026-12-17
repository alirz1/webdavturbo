package dav

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"html"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/alirz1/webdavturbo/internal/store"
)

func (h *Handler) serveOptions(rq *request) {
	w := rq.w.Header()
	w.Set("Allow", allowMethods)
	w.Set("DAV", "1, 2, 3, x-tree")
	w.Set("MS-Author-Via", "DAV")
	w.Set("Accept-Ranges", "bytes")
	w.Set("Link", `</.dav/tree/>; rel="tree"`)
	w.Set("Content-Length", "0")
	rq.w.WriteHeader(http.StatusOK)
}

// ---- GET / HEAD ----

func (h *Handler) serveGet(rq *request) {
	r := rq.r
	t, ok := h.resolve(rq, r.URL.Path, accessRO)
	if !ok {
		return
	}
	if t.root {
		h.serveIndex(rq, nil, "/")
		return
	}
	f, err := openNoatime(t.res.share.Root, t.res.fsName())
	if err != nil {
		h.fsError(rq, err)
		return
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		h.fsError(rq, err)
		return
	}
	if fi.IsDir() {
		h.serveIndex(rq, &t.res, t.res.href(true))
		return
	}
	if !fi.Mode().IsRegular() {
		http.Error(rq.w, "not a regular file", http.StatusForbidden)
		return
	}
	hd := rq.w.Header()
	hd.Set("ETag", etagFor(fi))
	hd.Set("Content-Type", contentType(fi.Name()))
	hd.Set("Accept-Ranges", "bytes")
	if cs, _ := h.store.GetChecksum(t.res.share.Name, t.res.rel, fi.Size(), fi.ModTime().UnixNano()); cs != nil && cs.SHA1 != "" {
		hd.Set("OC-Checksum", "SHA1:"+cs.SHA1)
	}
	var w http.ResponseWriter = rq.w
	if _, down := h.rates(rq.p, t.res.share); len(down) > 0 {
		w = h.limitWriter(r.Context(), rq.w, down)
	}
	http.ServeContent(w, r, "", fi.ModTime(), f)
}

// openNoatime opens a file for reading without updating its access time when
// the kernel allows it (files owned by the package user). On Btrfs the first
// read after a write otherwise updates atime, which has to join the running
// filesystem transaction and can wait behind a large commit.
func openNoatime(root *os.Root, name string) (*os.File, error) {
	f, err := root.OpenFile(name, os.O_RDONLY|syscall.O_NOATIME, 0)
	if errors.Is(err, os.ErrPermission) || errors.Is(err, syscall.EPERM) {
		return root.Open(name)
	}
	return f, err
}

// serveIndex renders a minimal HTML directory listing for browsers.
func (h *Handler) serveIndex(rq *request, dir *resource, href string) {
	rq.w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if rq.r.Method == http.MethodHead {
		rq.w.WriteHeader(http.StatusOK)
		return
	}
	var b strings.Builder
	b.WriteString("<!DOCTYPE html><html><head><meta charset=\"utf-8\"><title>")
	b.WriteString(html.EscapeString(href))
	b.WriteString("</title></head><body><h1>")
	b.WriteString(html.EscapeString(href))
	b.WriteString("</h1><ul>")
	if dir == nil {
		for _, s := range h.visibleShares(rq.p) {
			fmt.Fprintf(&b, "<li><a href=\"%s\">%s/</a></li>", html.EscapeString(resource{share: s, prefix: rq.base}.href(true)), html.EscapeString(s.Name))
		}
	} else {
		l := newWalker(dir.share, 1).list(dir.rel)
		if l.err != nil {
			h.fsError(rq, l.err)
			return
		}
		if len(l.entries) > 10000 {
			l.entries = l.entries[:10000]
		}
		for _, e := range l.entries {
			c := dir.child(e.name)
			name := e.name
			if e.info.IsDir() {
				name += "/"
			}
			fmt.Fprintf(&b, "<li><a href=\"%s\">%s</a></li>", html.EscapeString(c.href(e.info.IsDir())), html.EscapeString(name))
		}
	}
	b.WriteString("</ul></body></html>\n")
	io.WriteString(rq.w, b.String())
}

// ---- PUT ----

func randomSuffix() string {
	var b [8]byte
	rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

// parseOCMtime parses the X-OC-Mtime header (Unix seconds, possibly fractional).
func parseOCMtime(v string) (time.Time, bool) {
	v = strings.TrimSpace(v)
	if v == "" {
		return time.Time{}, false
	}
	f, err := strconv.ParseFloat(v, 64)
	if err != nil || f < 0 || f > 1e11 {
		return time.Time{}, false
	}
	sec := int64(f)
	nsec := int64((f - float64(sec)) * 1e9)
	return time.Unix(sec, nsec), true
}

func (h *Handler) servePut(rq *request) {
	r := rq.r
	t, ok := h.resolve(rq, r.URL.Path, accessRW)
	if !ok {
		return
	}
	if t.res.isRoot() || strings.HasSuffix(r.URL.Path, "/") {
		http.Error(rq.w, "cannot PUT to a collection", http.StatusMethodNotAllowed)
		return
	}
	if r.Header.Get("Content-Range") != "" {
		http.Error(rq.w, "partial PUT is not supported", http.StatusBadRequest)
		return
	}
	res := t.res
	s := res.share
	pfi, err := res.parent().stat()
	if err != nil || !pfi.IsDir() {
		http.Error(rq.w, "parent collection does not exist", http.StatusConflict)
		return
	}
	fi, err := res.stat()
	exists := err == nil
	if exists && fi.IsDir() {
		http.Error(rq.w, "cannot PUT to a collection", http.StatusMethodNotAllowed)
		return
	}
	if !h.checkPreconditions(rq, fi, exists) {
		return
	}
	targets := []lockTarget{{res: res}}
	if !exists {
		targets = append(targets, lockTarget{res: res.parent()})
	}
	if !h.checkWrite(rq, res, targets...) {
		return
	}
	// Quota pre-check from Content-Length or OC-Total-Length.
	want := r.ContentLength
	if v, err := strconv.ParseInt(r.Header.Get("OC-Total-Length"), 10, 64); err == nil && v > want {
		want = v
	}
	if want > 0 {
		if avail, _ := h.quotaFor(s); avail >= 0 && want > avail {
			http.Error(rq.w, "not enough free space", http.StatusInsufficientStorage)
			return
		}
	}

	tmp, f, err := createTemp(res)
	if err != nil {
		h.fsError(rq, err)
		return
	}
	committed := false
	defer func() {
		if !committed {
			f.Close()
			s.Root.Remove(tmp)
		}
	}()
	if r.ContentLength > 0 {
		preallocate(f, r.ContentLength)
	}
	var body io.Reader = r.Body
	if up, _ := h.rates(rq.p, s); len(up) > 0 {
		body = h.limitReader(r.Context(), body, up)
	}
	n, sum, err := copyHashed(f, body, h.cfg.Checksums)
	rq.bytes = n
	if err != nil {
		var mbe *http.MaxBytesError
		switch {
		case errors.As(err, &mbe):
			http.Error(rq.w, "request body too large", http.StatusRequestEntityTooLarge)
		case fsErrStatus(err) == http.StatusInsufficientStorage:
			http.Error(rq.w, "not enough free space", http.StatusInsufficientStorage)
		default:
			h.log.Info("upload aborted", "path", r.URL.Path, "bytes", n, "err", err)
			http.Error(rq.w, "upload failed", http.StatusBadRequest)
		}
		return
	}
	if r.ContentLength >= 0 && n != r.ContentLength {
		http.Error(rq.w, "body shorter than Content-Length", http.StatusBadRequest)
		return
	}
	committed = h.commitTemp(rq, res, tmp, f, &sum, exists)
}

// createTemp creates a hidden temporary file next to res.
func createTemp(res resource) (string, *os.File, error) {
	tmp := uploadTempPrefix + randomSuffix()
	if d := path.Dir(res.rel); d != "." {
		tmp = path.Join(d, tmp)
	}
	f, err := res.share.Root.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o666)
	return tmp, f, err
}

// commitTemp finishes an upload written to tmp: verifies OC-Checksum, makes the
// data durable, applies X-OC-Mtime, renames it over res and writes the response.
// sum may be nil when no checksums were computed. On false the caller removes tmp
// (f may already be closed; closing twice is harmless).
func (h *Handler) commitTemp(rq *request, res resource, tmp string, f *os.File, sum *sums, exists bool) bool {
	r := rq.r
	s := res.share
	if want := r.Header.Get("OC-Checksum"); want != "" && sum != nil && !checksumMatches(want, *sum) {
		http.Error(rq.w, "checksum mismatch", http.StatusBadRequest)
		return false
	}
	if err := h.syncer.Sync(f, s.Cfg.Durability); err != nil {
		h.fsError(rq, err)
		return false
	}
	mtime, setMtime := parseOCMtime(r.Header.Get("X-OC-Mtime"))
	if err := f.Close(); err != nil {
		h.fsError(rq, err)
		return false
	}
	if setMtime {
		if err := s.Root.Chtimes(tmp, mtime, mtime); err != nil {
			setMtime = false
		}
	}
	if err := s.Root.Rename(tmp, res.rel); err != nil {
		h.fsError(rq, err)
		return false
	}
	if s.Cfg.Durability == "strict" {
		if d, err := openDirFile(s, res.rel); err == nil {
			d.Sync()
			d.Close()
		}
	}
	nfi, err := res.stat()
	if err == nil && sum != nil && (sum.SHA1 != "" || sum.MD5 != "") {
		_ = h.store.PutChecksum(s.Name, res.rel, store.Checksum{Size: nfi.Size(), MtimeNs: nfi.ModTime().UnixNano(), SHA1: sum.SHA1, MD5: sum.MD5})
	}
	hd := rq.w.Header()
	if nfi != nil {
		et := etagFor(nfi)
		hd.Set("ETag", et)
		hd.Set("OC-ETag", et)
		hd.Set("OC-FileId", strconv.FormatUint(inode(nfi), 10))
	}
	if setMtime {
		hd.Set("X-OC-Mtime", "accepted")
	}
	if exists {
		rq.w.WriteHeader(http.StatusNoContent)
	} else {
		rq.w.WriteHeader(http.StatusCreated)
	}
	return true
}

// checksumMatches checks an OC-Checksum header ("SHA1:hex" or "MD5:hex").
func checksumMatches(hdr string, s sums) bool {
	algo, val, ok := strings.Cut(strings.TrimSpace(hdr), ":")
	if !ok {
		return true // unknown format: do not fail the upload
	}
	switch strings.ToUpper(algo) {
	case "SHA1":
		return s.SHA1 == "" || strings.EqualFold(s.SHA1, val)
	case "MD5":
		return s.MD5 == "" || strings.EqualFold(s.MD5, val)
	}
	return true
}

// checkPreconditions evaluates If-Match / If-None-Match / If-Unmodified-Since for writes.
func (h *Handler) checkPreconditions(rq *request, fi fs.FileInfo, exists bool) bool {
	r := rq.r
	etag := ""
	if exists {
		etag = etagFor(fi)
	}
	if im := r.Header.Get("If-Match"); im != "" {
		if !exists || !etagListMatch(im, etag) {
			http.Error(rq.w, "precondition failed", http.StatusPreconditionFailed)
			return false
		}
	}
	if inm := r.Header.Get("If-None-Match"); inm != "" {
		if exists && etagListMatch(inm, etag) {
			http.Error(rq.w, "precondition failed", http.StatusPreconditionFailed)
			return false
		}
	}
	if ius := r.Header.Get("If-Unmodified-Since"); ius != "" && exists {
		if t, err := http.ParseTime(ius); err == nil && fi.ModTime().Truncate(time.Second).After(t) {
			http.Error(rq.w, "precondition failed", http.StatusPreconditionFailed)
			return false
		}
	}
	return true
}

func etagListMatch(list, etag string) bool {
	if strings.TrimSpace(list) == "*" {
		return etag != ""
	}
	for _, e := range strings.Split(list, ",") {
		e = strings.TrimPrefix(strings.TrimSpace(e), "W/")
		if e != "" && e == etag {
			return true
		}
	}
	return false
}

// ---- DELETE ----

func (h *Handler) serveDelete(rq *request) {
	r := rq.r
	t, ok := h.resolve(rq, r.URL.Path, accessRW)
	if !ok {
		return
	}
	if t.res.isRoot() {
		http.Error(rq.w, "cannot delete a share", http.StatusForbidden)
		return
	}
	res := t.res
	fi, err := res.share.Root.Lstat(res.rel)
	if err != nil {
		h.fsError(rq, err)
		return
	}
	if !h.checkPreconditions(rq, fi, true) {
		return
	}
	if !h.checkWrite(rq, res, lockTarget{res: res, deep: true}, lockTarget{res: res.parent()}) {
		return
	}
	if err := h.remove(res); err != nil {
		h.fsError(rq, err)
		return
	}
	rq.w.WriteHeader(http.StatusNoContent)
}

// remove deletes res (to the share's recycle bin when enabled) and its metadata.
func (h *Handler) remove(res resource) error {
	s := res.share
	moved := false
	if *s.Cfg.RecycleBin {
		if fi, err := s.Root.Lstat("#recycle"); err == nil && fi.IsDir() {
			dst := "#recycle/" + res.rel
			if err := s.Root.MkdirAll(path.Dir(dst), 0o777); err == nil {
				if _, err := s.Root.Lstat(dst); err == nil {
					dst = uniqueName(s, dst)
				}
				if err := s.Root.Rename(res.rel, dst); err == nil {
					moved = true
				}
			}
		}
	}
	if !moved {
		if err := s.Root.RemoveAll(res.rel); err != nil {
			return err
		}
	}
	_ = h.store.DeleteTree(s.Name, res.rel)
	h.locks.RemoveTree(s.Name, res.rel)
	return nil
}

func uniqueName(s *Share, p string) string {
	ext := path.Ext(p)
	base := strings.TrimSuffix(p, ext)
	for i := 1; i < 10000; i++ {
		c := fmt.Sprintf("%s (%d)%s", base, i, ext)
		if _, err := s.Root.Lstat(c); err != nil {
			return c
		}
	}
	return base + "-" + randomSuffix() + ext
}

// ---- MKCOL ----

func (h *Handler) serveMkcol(rq *request) {
	r := rq.r
	t, ok := h.resolve(rq, r.URL.Path, accessRW)
	if !ok {
		return
	}
	if r.ContentLength > 0 || r.Header.Get("Transfer-Encoding") != "" {
		b, _ := io.ReadAll(io.LimitReader(r.Body, 1))
		if len(b) > 0 {
			http.Error(rq.w, "MKCOL with a body is not supported", http.StatusUnsupportedMediaType)
			return
		}
	}
	res := t.res
	if res.isRoot() {
		http.Error(rq.w, "already exists", http.StatusMethodNotAllowed)
		return
	}
	if _, err := res.share.Root.Lstat(res.rel); err == nil {
		http.Error(rq.w, "already exists", http.StatusMethodNotAllowed)
		return
	}
	pfi, err := res.parent().stat()
	if err != nil || !pfi.IsDir() {
		http.Error(rq.w, "parent collection does not exist", http.StatusConflict)
		return
	}
	if !h.checkWrite(rq, res, lockTarget{res: res}, lockTarget{res: res.parent()}) {
		return
	}
	if err := res.share.Root.Mkdir(res.rel, 0o777); err != nil {
		h.fsError(rq, err)
		return
	}
	rq.w.WriteHeader(http.StatusCreated)
}

// ---- PROPPATCH ----

func (h *Handler) serveProppatch(rq *request) {
	r := rq.r
	t, ok := h.resolve(rq, r.URL.Path, accessRW)
	if !ok {
		return
	}
	res := t.res
	fi, err := res.stat()
	if err != nil {
		h.fsError(rq, err)
		return
	}
	body, err := readBody(r.Body, int64(h.cfg.Limits.MaxXMLBody))
	if err != nil {
		http.Error(rq.w, err.Error(), http.StatusRequestEntityTooLarge)
		return
	}
	ops, err := parseProppatch(body)
	if err != nil {
		http.Error(rq.w, "malformed PROPPATCH body", http.StatusBadRequest)
		return
	}
	if !h.checkWrite(rq, res, lockTarget{res: res}) {
		return
	}
	// Validate everything first: PROPPATCH is all-or-nothing.
	failed := map[int]int{}
	var mtime *time.Time
	for i, op := range ops {
		if !validXMLName(op.name.Local) {
			failed[i] = http.StatusForbidden
			continue
		}
		switch {
		case op.name == pLastModified || op.name == pMSLastMod:
			if op.remove {
				if op.name == pLastModified {
					failed[i] = http.StatusForbidden
				}
				continue
			}
			tm, err := http.ParseTime(strings.TrimSpace(op.text))
			if err != nil {
				failed[i] = http.StatusConflict
				continue
			}
			mtime = &tm
		case liveProps[op.name]:
			failed[i] = http.StatusForbidden // protected
		}
	}
	var pss []propstat
	if len(failed) > 0 {
		byStatus := map[int][]propValue{}
		for i, op := range ops {
			code, bad := failed[i]
			if !bad {
				code = http.StatusFailedDependency
			}
			byStatus[code] = append(byStatus[code], propValue{name: op.name})
		}
		for code, ps := range byStatus {
			pss = append(pss, propstat{status: code, props: ps, empty: true})
		}
	} else {
		set := store.Props{}
		var remove []string
		for _, op := range ops {
			if op.name == pLastModified {
				continue
			}
			if op.remove {
				delete(set, op.name.clark())
				remove = append(remove, op.name.clark())
			} else {
				set[op.name.clark()] = op.value
				remove = removeString(remove, op.name.clark())
			}
		}
		if mtime != nil {
			if err := res.share.Root.Chtimes(res.fsName(), *mtime, *mtime); err != nil {
				h.fsError(rq, err)
				return
			}
			h.retimeChecksum(res, fi, *mtime)
		}
		if err := h.store.PatchProps(res.share.Name, res.rel, set, remove); err != nil {
			h.fsError(rq, err)
			return
		}
		var ps []propValue
		for _, op := range ops {
			ps = append(ps, propValue{name: op.name})
		}
		pss = []propstat{{status: http.StatusOK, props: ps, empty: true}}
	}
	rq.w.Header().Set("Content-Type", `application/xml; charset="utf-8"`)
	rq.w.WriteHeader(http.StatusMultiStatus)
	ms := newMSWriter(rq.w)
	ms.response(res.href(fi.IsDir()), pss)
	ms.end()
}

// retimeChecksum keeps a stored checksum valid after a client changes the mtime.
func (h *Handler) retimeChecksum(res resource, old fs.FileInfo, mtime time.Time) {
	if old.IsDir() {
		return
	}
	cs, _ := h.store.GetChecksum(res.share.Name, res.rel, old.Size(), old.ModTime().UnixNano())
	if cs == nil {
		return
	}
	if nfi, err := res.stat(); err == nil {
		cs.MtimeNs = nfi.ModTime().UnixNano()
		_ = h.store.PutChecksum(res.share.Name, res.rel, *cs)
	}
}

func removeString(list []string, s string) []string {
	out := list[:0]
	for _, x := range list {
		if x != s {
			out = append(out, x)
		}
	}
	return out
}
