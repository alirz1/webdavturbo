package dav

import (
	"net/http"
	"strings"

	"github.com/alirz1/webdavturbo/internal/store"
)

// lockTarget is a resource a write affects. deep includes its descendants.
type lockTarget struct {
	res  resource
	deep bool
}

// evalIf evaluates the If header (RFC 4918 10.4). It returns true when the header
// is absent or at least one list matches.
func (h *Handler) evalIf(rq *request, def resource) bool {
	if !rq.hasIf {
		return true
	}
	for _, l := range rq.lists {
		res := def
		if l.resource != "" {
			up, ok := headerURLPath(l.resource)
			if !ok {
				continue
			}
			lp, ok := h.localPath(rq, up)
			if !ok {
				continue
			}
			share, rel, err := splitPath(lp)
			if err != nil || share == "" || h.shares[share] == nil {
				continue
			}
			res = resource{h.shares[share], rel, rq.base}.resolveUnicode()
		}
		if h.listMatches(l, res) {
			return true
		}
	}
	return false
}

func (h *Handler) listMatches(l ifList, res resource) bool {
	var etag string
	etagLoaded := false
	for _, c := range l.conds {
		var match bool
		if c.token != "" {
			if lk, ok := h.locks.Get(c.token); ok {
				match = lk.Share == res.share.Name && relCovers(lk.Root, lk.Depth, res.rel)
			}
		} else {
			if !etagLoaded {
				etagLoaded = true
				if fi, err := res.stat(); err == nil {
					etag = etagFor(fi)
				}
			}
			match = etag != "" && strings.TrimPrefix(c.etag, "W/") == etag
		}
		if c.not {
			match = !match
		}
		if !match {
			return false
		}
	}
	return true
}

// checkWrite verifies the If header and that the client holds every lock on the
// targets. On failure it writes the response and returns false.
func (h *Handler) checkWrite(rq *request, primary resource, targets ...lockTarget) bool {
	if !h.evalIf(rq, primary) {
		http.Error(rq.w, "precondition failed", http.StatusPreconditionFailed)
		return false
	}
	for _, t := range targets {
		var locks []store.LockRecord
		if t.deep {
			locks = h.locks.CoveringOrBelow(t.res.share.Name, t.res.rel)
		} else {
			locks = h.locks.Covering(t.res.share.Name, t.res.rel)
		}
		for _, l := range locks {
			if rq.submitted[l.Token] && l.Principal == rq.p.Name {
				continue
			}
			root := resource{t.res.share, l.Root, t.res.prefix}
			dir := false
			if fi, err := root.stat(); err == nil {
				dir = fi.IsDir()
			}
			davError(rq.w, http.StatusLocked, "<D:lock-token-submitted><D:href>"+xmlEsc(root.href(dir))+"</D:href></D:lock-token-submitted>")
			return false
		}
	}
	return true
}
