package dav

import (
	"errors"
	"io/fs"
	"net/http"
	"os"
	"strings"
)

func (h *Handler) serveCopyMove(rq *request) {
	r := rq.r
	move := r.Method == "MOVE"
	need := accessRO
	if move {
		need = accessRW
	}
	src, ok := h.resolve(rq, r.URL.Path, need)
	if !ok {
		return
	}
	if src.res.isRoot() {
		http.Error(rq.w, "cannot copy or move a share", http.StatusForbidden)
		return
	}
	dh := r.Header.Get("Destination")
	if dh == "" {
		http.Error(rq.w, "missing Destination header", http.StatusBadRequest)
		return
	}
	dp, ok := headerURLPath(dh)
	if !ok {
		http.Error(rq.w, "malformed Destination header", http.StatusBadRequest)
		return
	}
	dp, ok = h.localPath(rq, dp)
	if !ok {
		http.Error(rq.w, "Destination is outside the file tree", http.StatusBadGateway)
		return
	}
	rq.dest = dp
	dst, ok := h.resolve(rq, dp, accessRW)
	if !ok {
		return
	}
	if dst.res.isRoot() {
		http.Error(rq.w, "cannot overwrite a share", http.StatusForbidden)
		return
	}
	overwrite := true
	switch strings.ToUpper(strings.TrimSpace(r.Header.Get("Overwrite"))) {
	case "", "T":
	case "F":
		overwrite = false
	default:
		http.Error(rq.w, "invalid Overwrite header", http.StatusBadRequest)
		return
	}
	sfi, err := src.res.share.Root.Lstat(src.res.rel)
	if err != nil {
		h.fsError(rq, err)
		return
	}
	if sfi.Mode()&fs.ModeSymlink != 0 {
		if sfi, err = src.res.stat(); err != nil {
			h.fsError(rq, err)
			return
		}
	}
	depth, ok := parseDepth(r.Header.Get("Depth"), depthInfinity)
	if !ok || depth == 1 || (move && depth != depthInfinity && sfi.IsDir()) {
		http.Error(rq.w, "invalid Depth header", http.StatusBadRequest)
		return
	}
	if src.res.share == dst.res.share && (src.res.rel == dst.res.rel || src.res.isAncestorOf(dst.res)) {
		http.Error(rq.w, "source and destination overlap", http.StatusForbidden)
		return
	}
	pfi, err := dst.res.parent().stat()
	if err != nil || !pfi.IsDir() {
		http.Error(rq.w, "destination parent does not exist", http.StatusConflict)
		return
	}
	dfi, derr := dst.res.share.Root.Lstat(dst.res.rel)
	dexists := derr == nil
	if dexists && !overwrite {
		http.Error(rq.w, "destination exists", http.StatusPreconditionFailed)
		return
	}
	if dexists && dst.res.isAncestorOf(src.res) {
		http.Error(rq.w, "destination contains the source", http.StatusForbidden)
		return
	}
	targets := []lockTarget{{res: dst.res, deep: true}, {res: dst.res.parent()}}
	if move {
		targets = append(targets, lockTarget{res: src.res, deep: true}, lockTarget{res: src.res.parent()})
	}
	if !h.checkWrite(rq, src.res, targets...) {
		return
	}
	if dexists {
		_ = dfi
		if err := h.removeForOverwrite(dst.res); err != nil {
			h.fsError(rq, err)
			return
		}
	}

	var failures []copyFailure
	if move {
		failures, err = h.move(src.res, dst.res, sfi)
	} else {
		failures, err = h.copyTree(src.res, dst.res, sfi, depth)
	}
	if err != nil {
		h.fsError(rq, err)
		return
	}
	if len(failures) > 0 {
		rq.w.Header().Set("Content-Type", `application/xml; charset="utf-8"`)
		rq.w.WriteHeader(http.StatusMultiStatus)
		ms := newMSWriter(rq.w)
		for _, f := range failures {
			ms.status(f.res.href(f.dir), fsErrStatus(f.err), "", "")
		}
		ms.end()
		return
	}
	if dexists {
		rq.w.WriteHeader(http.StatusNoContent)
	} else {
		rq.w.WriteHeader(http.StatusCreated)
	}
}

type copyFailure struct {
	res resource
	dir bool
	err error
}

// removeForOverwrite deletes an existing destination permanently (not to the
// recycle bin: the client replaces it).
func (h *Handler) removeForOverwrite(res resource) error {
	if err := res.share.Root.RemoveAll(res.rel); err != nil {
		return err
	}
	_ = h.store.DeleteTree(res.share.Name, res.rel)
	h.locks.RemoveTree(res.share.Name, res.rel)
	return nil
}

func (h *Handler) move(src, dst resource, sfi fs.FileInfo) ([]copyFailure, error) {
	if src.share == dst.share {
		err := src.share.Root.Rename(src.rel, dst.rel)
		if err == nil {
			_ = h.store.CopyTree(src.share.Name, src.rel, dst.share.Name, dst.rel, true)
			h.locks.RemoveTree(src.share.Name, src.rel)
			return nil, nil
		}
		if !isCrossDevice(err) {
			return nil, err
		}
	}
	// Different shares or filesystems: copy, then delete the source.
	failures, err := h.copyTree(src, dst, sfi, depthInfinity)
	if err != nil || len(failures) > 0 {
		return failures, err
	}
	if err := src.share.Root.RemoveAll(src.rel); err != nil {
		return nil, err
	}
	_ = h.store.DeleteTree(src.share.Name, src.rel)
	h.locks.RemoveTree(src.share.Name, src.rel)
	return nil, nil
}

func isCrossDevice(err error) bool {
	var le *os.LinkError
	if errors.As(err, &le) {
		return strings.Contains(le.Err.Error(), "cross-device")
	}
	return strings.Contains(err.Error(), "cross-device")
}

// copyTree copies src to dst. Files keep their modification time.
func (h *Handler) copyTree(src, dst resource, sfi fs.FileInfo, depth int) ([]copyFailure, error) {
	if !sfi.IsDir() {
		if err := copyFile(src, dst, sfi); err != nil {
			return nil, err
		}
		_ = h.store.CopyTree(src.share.Name, src.rel, dst.share.Name, dst.rel, false)
		return nil, nil
	}
	if err := dst.share.Root.Mkdir(dst.rel, 0o777); err != nil {
		return nil, err
	}
	_ = h.store.PatchProps(dst.share.Name, dst.rel, mustProps(h, src), nil)
	var failures []copyFailure
	if depth == depthInfinity {
		w := newWalker(src.share, 1)
		w.hideJunk = false
		var walk func(s, d resource) error
		walk = func(s, d resource) error {
			l := w.list(s.rel)
			if l.err != nil {
				failures = append(failures, copyFailure{s, true, l.err})
				return nil
			}
			for _, e := range l.entries {
				cs, cd := s.child(e.name), d.child(e.name)
				if e.info.IsDir() {
					if err := dst.share.Root.Mkdir(cd.rel, 0o777); err != nil {
						failures = append(failures, copyFailure{cs, true, err})
						continue
					}
					_ = h.store.PatchProps(dst.share.Name, cd.rel, mustProps(h, cs), nil)
					if err := walk(cs, cd); err != nil {
						return err
					}
					continue
				}
				if err := copyFile(cs, cd, e.info); err != nil {
					failures = append(failures, copyFailure{cs, false, err})
					continue
				}
				_ = h.store.CopyTree(src.share.Name, cs.rel, dst.share.Name, cd.rel, false)
			}
			return nil
		}
		if err := walk(src, dst); err != nil {
			return failures, err
		}
	}
	return failures, nil
}

func mustProps(h *Handler, r resource) map[string]string {
	p, _ := h.store.GetProps(r.share.Name, r.rel)
	return p
}

func copyFile(src, dst resource, sfi fs.FileInfo) error {
	in, err := src.share.Root.Open(src.rel)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := dst.share.Root.OpenFile(dst.rel, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o666)
	if err != nil {
		return err
	}
	if err := cloneOrCopy(out, in); err != nil {
		out.Close()
		dst.share.Root.Remove(dst.rel)
		return err
	}
	if err := out.Close(); err != nil {
		dst.share.Root.Remove(dst.rel)
		return err
	}
	mt := sfi.ModTime()
	return dst.share.Root.Chtimes(dst.rel, mt, mt)
}
