package dav

// Chunked uploads in the ownCloud/Nextcloud style, as used by the Nextcloud
// desktop client and rclone (vendor nextcloud):
//
//	MKCOL  {uploads}/{id}                      start a session (Destination optional)
//	PUT    {uploads}/{id}/{chunk}              store a chunk; names are "N" (1..10000,
//	                                           v2) or "START-END" byte offsets (rclone)
//	MOVE   {uploads}/{id}/.file                assemble into Destination (OC-Total-Length,
//	                                           X-OC-Mtime, OC-Checksum honoured)
//	DELETE {uploads}/{id}                      abort
//	PROPFIND {uploads}/{id}                    list received chunks (to resume)
//
// Chunks are kept below data_dir/uploads. While chunks arrive in order they are
// hashed in the background, so assembly does not need to read the data again;
// on Btrfs the chunks are then reflinked into the destination, which makes the
// final MOVE nearly instant even for very large files.

import (
	"crypto/md5"
	"crypto/sha1"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/sys/unix"
)

const (
	uploadExpiry   = 24 * time.Hour
	maxChunkNumber = 10000
	sessionMetaDir = ".meta"
)

// uploadArea manages chunk sessions below data_dir/uploads.
type uploadArea struct {
	root *os.Root
	dir  string
	mu   sync.Mutex
	sess map[string]*upSession
	stop chan struct{}
	done chan struct{}
}

// upSession is the in-memory state of one upload session.
type upSession struct {
	mu         sync.Mutex
	assembling bool
	// incremental hashing of chunks received in order
	valid  bool
	algos  []string
	hs     []hash.Hash
	hashed []string // chunk names hashed so far, in order
	bytes  int64
}

func newUploadArea(dataDir string) (*uploadArea, error) {
	dir := filepath.Join(dataDir, "uploads")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	a := &uploadArea{root: root, dir: dir, sess: map[string]*upSession{}, stop: make(chan struct{}), done: make(chan struct{})}
	go a.janitor()
	return a, nil
}

func (a *uploadArea) close() {
	close(a.stop)
	<-a.done
	a.root.Close()
}

// janitor removes sessions with no activity for uploadExpiry.
func (a *uploadArea) janitor() {
	defer close(a.done)
	t := time.NewTicker(time.Hour)
	defer t.Stop()
	for {
		a.expire(time.Now().Add(-uploadExpiry))
		select {
		case <-a.stop:
			return
		case <-t.C:
		}
	}
}

func (a *uploadArea) expire(before time.Time) {
	users, err := os.ReadDir(a.dir)
	if err != nil {
		return
	}
	for _, u := range users {
		if !u.IsDir() {
			continue
		}
		ids, err := os.ReadDir(filepath.Join(a.dir, u.Name()))
		if err != nil {
			continue
		}
		for _, id := range ids {
			key := u.Name() + "/" + id.Name()
			fi, err := a.root.Stat(key)
			if err != nil || fi.ModTime().After(before) {
				continue
			}
			a.mu.Lock()
			s := a.sess[key]
			a.mu.Unlock()
			if s != nil {
				s.mu.Lock()
				busy := s.assembling
				s.mu.Unlock()
				if busy {
					continue
				}
			}
			a.root.RemoveAll(key)
			a.forget(key)
		}
	}
}

func (a *uploadArea) session(key string, create bool, algos []string) *upSession {
	a.mu.Lock()
	defer a.mu.Unlock()
	s := a.sess[key]
	if s == nil {
		s = &upSession{valid: create, algos: algos}
		for _, al := range algos {
			switch al {
			case "sha1":
				s.hs = append(s.hs, sha1.New())
			case "md5":
				s.hs = append(s.hs, md5.New())
			}
		}
		a.sess[key] = s
	}
	return s
}

func (a *uploadArea) forget(key string) {
	a.mu.Lock()
	delete(a.sess, key)
	a.mu.Unlock()
}

// chunkInfo describes a stored chunk.
type chunkInfo struct {
	name       string
	key        int64 // sort key: chunk number or start offset
	ranged     bool  // "START-END" form
	start, end int64
	size       int64
}

// parseChunkName accepts "N" (0..10000) or "START-END" byte ranges.
func parseChunkName(name string) (chunkInfo, bool) {
	if a, b, ok := strings.Cut(name, "-"); ok {
		s, err1 := strconv.ParseInt(a, 10, 64)
		e, err2 := strconv.ParseInt(b, 10, 64)
		if err1 != nil || err2 != nil || s < 0 || e < s || !allDigits(a) || !allDigits(b) {
			return chunkInfo{}, false
		}
		return chunkInfo{name: name, key: s, ranged: true, start: s, end: e}, true
	}
	n, err := strconv.ParseInt(name, 10, 64)
	if err != nil || n < 0 || n > maxChunkNumber || !allDigits(name) {
		return chunkInfo{}, false
	}
	return chunkInfo{name: name, key: n}, true
}

func allDigits(s string) bool {
	if s == "" {
		return false
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

// validSessionID accepts one path segment of reasonable length.
func validSessionID(id string) bool {
	if id == "" || len(id) > 200 || id == "." || id == ".." || strings.HasPrefix(id, ".") {
		return false
	}
	for _, c := range id {
		if c < 0x20 || c == 0x7f || c == '/' || c == '\\' {
			return false
		}
	}
	return true
}

// listChunks returns the stored chunks of a session sorted by position.
func (a *uploadArea) listChunks(key string) ([]chunkInfo, error) {
	ents, err := os.ReadDir(filepath.Join(a.dir, key))
	if err != nil {
		return nil, err
	}
	var out []chunkInfo
	for _, e := range ents {
		ci, ok := parseChunkName(e.Name())
		if !ok || !e.Type().IsRegular() {
			continue
		}
		fi, err := e.Info()
		if err != nil {
			continue
		}
		ci.size = fi.Size()
		out = append(out, ci)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].key < out[j].key })
	return out, nil
}

// advance hashes chunks that continue the in-order prefix. Runs with s.mu held.
func (a *uploadArea) advance(key string, s *upSession) {
	if !s.valid || len(s.hs) == 0 {
		return
	}
	chunks, err := a.listChunks(key)
	if err != nil {
		s.valid = false
		return
	}
	for i, c := range chunks {
		if i < len(s.hashed) {
			if s.hashed[i] != c.name {
				s.valid = false // a chunk arrived before already-hashed ones
				return
			}
			continue
		}
		if c.ranged && c.start != s.bytes {
			return // gap: wait for the missing range
		}
		if !c.ranged && i > 0 && c.key != chunks[i-1].key+1 {
			return // gap in numbering
		}
		if err := a.hashChunk(key, c.name, s); err != nil {
			s.valid = false
			return
		}
		s.hashed = append(s.hashed, c.name)
		s.bytes += c.size
	}
}

// hashChunk feeds one chunk to all hashers in parallel.
func (a *uploadArea) hashChunk(key, name string, s *upSession) error {
	f, err := a.root.Open(key + "/" + name)
	if err != nil {
		return err
	}
	defer f.Close()
	ws := make([]io.Writer, len(s.hs))
	for i, h := range s.hs {
		ws[i] = h
	}
	_, _, err = copyHashed(io.MultiWriter(ws...), f, nil)
	return err
}

// ---- request handling ----

func (h *Handler) serveUploads(rq *request) {
	if h.uploads == nil {
		http.Error(rq.w, "chunked uploads are not available", http.StatusNotImplemented)
		return
	}
	if rq.p.IsAnonymous() {
		h.challenge(rq)
		return
	}
	if rq.p.ReadOnly {
		http.Error(rq.w, "read-only account", http.StatusForbidden)
		return
	}
	user := hex.EncodeToString([]byte(strings.ToLower(rq.p.Name)))
	rest := strings.Trim(rq.r.URL.Path, "/")
	var id, name string
	if rest != "" {
		var more string
		id, more, _ = strings.Cut(rest, "/")
		if strings.Contains(more, "/") || !validSessionID(id) {
			http.Error(rq.w, "bad upload path", http.StatusBadRequest)
			return
		}
		name = more
	}
	key := user + "/" + id
	switch rq.r.Method {
	case "PROPFIND":
		h.uploadPropfind(rq, user, id)
	case "MKCOL":
		if id == "" || name != "" {
			http.Error(rq.w, "MKCOL needs an upload id", http.StatusMethodNotAllowed)
			return
		}
		h.uploadMkcol(rq, user, key)
	case http.MethodPut:
		if id == "" || name == "" {
			http.Error(rq.w, "PUT needs a chunk name", http.StatusMethodNotAllowed)
			return
		}
		h.uploadPut(rq, key, name)
	case "MOVE":
		if name != ".file" {
			http.Error(rq.w, "only .file can be moved", http.StatusForbidden)
			return
		}
		h.uploadAssemble(rq, key)
	case http.MethodDelete:
		if id == "" {
			http.Error(rq.w, "cannot delete the upload root", http.StatusForbidden)
			return
		}
		h.uploadDelete(rq, key, name)
	case http.MethodGet, http.MethodHead:
		http.Error(rq.w, "chunks cannot be downloaded", http.StatusForbidden)
	default:
		rq.w.Header().Set("Allow", "OPTIONS, PROPFIND, MKCOL, PUT, MOVE, DELETE")
		http.Error(rq.w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (h *Handler) uploadMkcol(rq *request, user, key string) {
	u := h.uploads
	if err := u.root.MkdirAll(user, 0o700); err != nil {
		h.fsError(rq, err)
		return
	}
	if err := u.root.Mkdir(key, 0o700); err != nil {
		if errors.Is(err, fs.ErrExist) {
			http.Error(rq.w, "upload already exists", http.StatusMethodNotAllowed)
			return
		}
		h.fsError(rq, err)
		return
	}
	u.forget(key)
	u.session(key, true, h.cfg.Checksums)
	rq.w.WriteHeader(http.StatusCreated)
}

// uploadDestination resolves an optional Destination header for quota checks.
func (h *Handler) uploadDestination(rq *request) (resource, bool) {
	dh := rq.r.Header.Get("Destination")
	if dh == "" {
		return resource{}, false
	}
	p, ok := headerURLPath(dh)
	if !ok {
		return resource{}, false
	}
	if p, ok = h.localPath(rq, p); !ok {
		return resource{}, false
	}
	share, rel, err := splitPath(p)
	if err != nil || share == "" || h.shares[share] == nil || rel == "" {
		return resource{}, false
	}
	s := h.shares[share]
	if shareAccess(rq.p, s, h.groups) < accessRW {
		return resource{}, false
	}
	return resource{share: s, rel: rel}, true
}

func (h *Handler) uploadPut(rq *request, key, name string) {
	u := h.uploads
	r := rq.r
	ci, ok := parseChunkName(name)
	if !ok {
		http.Error(rq.w, "chunk names must be a number (1-10000) or START-END", http.StatusBadRequest)
		return
	}
	if fi, err := u.root.Stat(key); err != nil || !fi.IsDir() {
		http.Error(rq.w, "upload does not exist", http.StatusConflict)
		return
	}
	var share *Share
	if dst, ok := h.uploadDestination(rq); ok {
		share = dst.share
		if total, err := strconv.ParseInt(r.Header.Get("OC-Total-Length"), 10, 64); err == nil && total > 0 {
			if avail, _ := h.quotaFor(share); avail >= 0 && total > avail {
				http.Error(rq.w, "not enough free space", http.StatusInsufficientStorage)
				return
			}
		}
	}
	if ci.ranged && r.ContentLength >= 0 && r.ContentLength != ci.end-ci.start+1 {
		http.Error(rq.w, "chunk length does not match its range", http.StatusBadRequest)
		return
	}
	tmp := key + "/.part-" + randomSuffix()
	f, err := u.root.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		h.fsError(rq, err)
		return
	}
	ok = false
	defer func() {
		if !ok {
			f.Close()
			u.root.Remove(tmp)
		}
	}()
	if r.ContentLength > 0 {
		preallocate(f, r.ContentLength)
	}
	var body io.Reader = r.Body
	if up, _ := h.rates(rq.p, share); len(up) > 0 {
		body = h.limitReader(r.Context(), body, up)
	}
	n, _, err := copyHashed(f, body, nil)
	rq.bytes = n
	if err != nil {
		if fsErrStatus(err) == http.StatusInsufficientStorage {
			http.Error(rq.w, "not enough free space", http.StatusInsufficientStorage)
		} else {
			http.Error(rq.w, "upload failed", http.StatusBadRequest)
		}
		return
	}
	if r.ContentLength >= 0 && n != r.ContentLength {
		http.Error(rq.w, "body shorter than Content-Length", http.StatusBadRequest)
		return
	}
	if ci.ranged && n != ci.end-ci.start+1 {
		http.Error(rq.w, "chunk length does not match its range", http.StatusBadRequest)
		return
	}
	if err := f.Close(); err != nil {
		h.fsError(rq, err)
		return
	}
	s := u.session(key, false, h.cfg.Checksums)
	s.mu.Lock()
	if s.assembling {
		s.mu.Unlock()
		http.Error(rq.w, "upload is being assembled", http.StatusLocked)
		return
	}
	for _, hn := range s.hashed {
		if hn == name {
			s.valid = false // replacing an already hashed chunk
		}
	}
	if err := u.root.Rename(tmp, key+"/"+name); err != nil {
		s.mu.Unlock()
		h.fsError(rq, err)
		return
	}
	ok = true
	s.mu.Unlock()
	go func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		if !s.assembling {
			u.advance(key, s)
		}
	}()
	rq.w.WriteHeader(http.StatusCreated)
}

func (h *Handler) uploadDelete(rq *request, key, name string) {
	u := h.uploads
	target := key
	if name != "" {
		if _, ok := parseChunkName(name); !ok {
			http.NotFound(rq.w, rq.r)
			return
		}
		target = key + "/" + name
	}
	if _, err := u.root.Stat(target); err != nil {
		http.NotFound(rq.w, rq.r)
		return
	}
	s := u.session(key, false, h.cfg.Checksums)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.assembling {
		http.Error(rq.w, "upload is being assembled", http.StatusLocked)
		return
	}
	if err := u.root.RemoveAll(target); err != nil {
		h.fsError(rq, err)
		return
	}
	if name == "" {
		u.forget(key)
	} else {
		s.valid = false
	}
	rq.w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) uploadPropfind(rq *request, user, id string) {
	u := h.uploads
	depth := rq.r.Header.Get("Depth")
	base := strings.TrimSuffix(rq.base, "/")
	rq.w.Header().Set("Content-Type", `application/xml; charset="utf-8"`)
	type entry struct {
		href string
		dir  bool
		size int64
		mod  time.Time
	}
	var ents []entry
	if id == "" {
		ents = append(ents, entry{href: base + "/", dir: true, mod: time.Now()})
		if depth != "0" {
			list, _ := os.ReadDir(filepath.Join(u.dir, user))
			for _, e := range list {
				if fi, err := e.Info(); err == nil && e.IsDir() {
					ents = append(ents, entry{href: base + "/" + id + e.Name() + "/", dir: true, mod: fi.ModTime()})
				}
			}
		}
	} else {
		fi, err := u.root.Stat(user + "/" + id)
		if err != nil {
			http.NotFound(rq.w, rq.r)
			return
		}
		ents = append(ents, entry{href: base + "/" + id + "/", dir: true, mod: fi.ModTime()})
		if depth != "0" {
			chunks, _ := u.listChunks(user + "/" + id)
			for _, c := range chunks {
				cfi, err := u.root.Stat(user + "/" + id + "/" + c.name)
				if err != nil {
					continue
				}
				ents = append(ents, entry{href: base + "/" + id + "/" + c.name, size: c.size, mod: cfi.ModTime()})
			}
		}
	}
	var b strings.Builder
	b.WriteString(`<?xml version="1.0" encoding="utf-8"?>` + "\n" + `<D:multistatus xmlns:D="DAV:">`)
	for _, e := range ents {
		b.WriteString("<D:response><D:href>")
		xmlEscape(&b, escapePath(e.href, e.dir))
		b.WriteString("</D:href><D:propstat><D:prop>")
		if e.dir {
			b.WriteString("<D:resourcetype><D:collection/></D:resourcetype>")
		} else {
			fmt.Fprintf(&b, "<D:resourcetype/><D:getcontentlength>%d</D:getcontentlength>", e.size)
		}
		fmt.Fprintf(&b, "<D:getlastmodified>%s</D:getlastmodified>", e.mod.UTC().Format(http.TimeFormat))
		b.WriteString("</D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>")
	}
	b.WriteString("</D:multistatus>\n")
	rq.w.WriteHeader(http.StatusMultiStatus)
	io.WriteString(rq.w, b.String())
}

// uploadAssemble implements MOVE {id}/.file.
func (h *Handler) uploadAssemble(rq *request, key string) {
	u := h.uploads
	r := rq.r
	if fi, err := u.root.Stat(key); err != nil || !fi.IsDir() {
		http.NotFound(rq.w, r)
		return
	}
	if r.Header.Get("Destination") == "" {
		http.Error(rq.w, "missing Destination header", http.StatusBadRequest)
		return
	}
	dp, ok := headerURLPath(r.Header.Get("Destination"))
	if !ok {
		http.Error(rq.w, "malformed Destination header", http.StatusBadRequest)
		return
	}
	if dp, ok = h.localPath(rq, dp); !ok {
		http.Error(rq.w, "Destination is outside the file tree", http.StatusBadGateway)
		return
	}
	rq.dest = dp
	t, ok := h.resolve(rq, dp, accessRW)
	if !ok {
		return
	}
	if t.res.isRoot() || strings.HasSuffix(dp, "/") {
		http.Error(rq.w, "cannot assemble onto a collection", http.StatusConflict)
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
		http.Error(rq.w, "cannot overwrite a collection", http.StatusConflict)
		return
	}
	if !h.checkPreconditions(rq, fi, exists) {
		return
	}
	if ow := strings.ToUpper(strings.TrimSpace(r.Header.Get("Overwrite"))); ow == "F" && exists {
		http.Error(rq.w, "destination exists", http.StatusPreconditionFailed)
		return
	}
	targets := []lockTarget{{res: res}}
	if !exists {
		targets = append(targets, lockTarget{res: res.parent()})
	}
	if !h.checkWrite(rq, res, targets...) {
		return
	}

	sess := u.session(key, false, h.cfg.Checksums)
	sess.mu.Lock()
	if sess.assembling {
		sess.mu.Unlock()
		http.Error(rq.w, "upload is being assembled", http.StatusLocked)
		return
	}
	sess.assembling = true
	u.advance(key, sess) // catch up with chunks whose background hashing is pending
	sess.mu.Unlock()
	finished := false
	defer func() {
		if !finished {
			sess.mu.Lock()
			sess.assembling = false
			sess.mu.Unlock()
		}
	}()

	chunks, err := u.listChunks(key)
	if err != nil || len(chunks) == 0 {
		http.Error(rq.w, "no chunks uploaded", http.StatusBadRequest)
		return
	}
	var total int64
	for i, c := range chunks {
		if c.ranged {
			if c.start != total || c.size != c.end-c.start+1 {
				http.Error(rq.w, fmt.Sprintf("chunk %s does not continue at byte %d", c.name, total), http.StatusBadRequest)
				return
			}
		} else if i > 0 && chunks[i-1].ranged {
			http.Error(rq.w, "mixed chunk naming", http.StatusBadRequest)
			return
		}
		total += c.size
	}
	if v := r.Header.Get("OC-Total-Length"); v != "" {
		want, err := strconv.ParseInt(v, 10, 64)
		if err != nil || want != total {
			http.Error(rq.w, fmt.Sprintf("uploaded %d bytes, OC-Total-Length is %s", total, v), http.StatusBadRequest)
			return
		}
	}
	if avail, _ := h.quotaFor(s); avail >= 0 && total > avail {
		http.Error(rq.w, "not enough free space", http.StatusInsufficientStorage)
		return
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

	// Hashes are complete when every chunk was hashed in order in the background.
	var sum *sums
	prehashed := sess.valid && len(sess.hashed) == len(chunks) && sess.bytes == total
	if prehashed {
		for i, c := range chunks {
			if sess.hashed[i] != c.name {
				prehashed = false
			}
		}
	}
	if prehashed && len(sess.hs) > 0 {
		sm := sums{}
		for i, al := range sess.algos {
			switch al {
			case "sha1":
				sm.SHA1 = hex.EncodeToString(sess.hs[i].Sum(nil))
			case "md5":
				sm.MD5 = hex.EncodeToString(sess.hs[i].Sum(nil))
			}
		}
		sum = &sm
	}
	needHash := len(h.cfg.Checksums) > 0 && sum == nil

	if needHash || !u.cloneInto(f, key, chunks) {
		// Copy (and hash) the data. Reset the file in case a clone got partway.
		if err := f.Truncate(0); err != nil {
			h.fsError(rq, err)
			return
		}
		if _, err := f.Seek(0, io.SeekStart); err != nil {
			h.fsError(rq, err)
			return
		}
		preallocate(f, total)
		var files []*os.File
		defer func() {
			for _, cf := range files {
				cf.Close()
			}
		}()
		readers := make([]io.Reader, 0, len(chunks))
		for _, c := range chunks {
			cf, err := u.root.Open(key + "/" + c.name)
			if err != nil {
				h.fsError(rq, err)
				return
			}
			files = append(files, cf)
			readers = append(readers, cf)
		}
		algos := h.cfg.Checksums
		if !needHash {
			algos = nil
		}
		n, sm, err := copyHashed(f, io.MultiReader(readers...), algos)
		if err != nil {
			h.fsError(rq, err)
			return
		}
		if n != total {
			http.Error(rq.w, "chunks changed during assembly", http.StatusConflict)
			return
		}
		if needHash {
			sum = &sm
		}
	}
	if !h.commitTemp(rq, res, tmp, f, sum, exists) {
		return
	}
	committed = true
	finished = true
	rq.bytes = total
	u.root.RemoveAll(key)
	u.forget(key)
}

// clonedAssemblies counts assemblies done by reflink (for tests and metrics).
var clonedAssemblies atomic.Int64

// cloneInto reflinks all chunks into f back to back. It reports false when the
// filesystem cannot clone them (different filesystem, not Btrfs/XFS, unaligned
// chunk sizes); the caller then copies.
func (u *uploadArea) cloneInto(f *os.File, key string, chunks []chunkInfo) bool {
	var off int64
	for _, c := range chunks {
		cf, err := u.root.Open(key + "/" + c.name)
		if err != nil {
			return false
		}
		err = unix.IoctlFileCloneRange(int(f.Fd()), &unix.FileCloneRange{
			Src_fd:      int64(cf.Fd()),
			Src_offset:  0,
			Src_length:  uint64(c.size),
			Dest_offset: uint64(off),
		})
		cf.Close()
		if err != nil {
			return false
		}
		off += c.size
	}
	clonedAssemblies.Add(1)
	return true
}
