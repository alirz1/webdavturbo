package dav

import (
	"errors"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/alirz1/webdavturbo/internal/store"
)

// parseTimeout parses a Timeout header ("Second-3600, Infinite"); 0 means default.
func parseTimeout(v string) time.Duration {
	for _, part := range strings.Split(v, ",") {
		part = strings.TrimSpace(part)
		if strings.EqualFold(part, "Infinite") {
			return 1<<63 - 1
		}
		if len(part) > 7 && strings.EqualFold(part[:7], "Second-") {
			if n, err := strconv.ParseInt(part[7:], 10, 64); err == nil && n > 0 {
				if n > 1<<32 {
					n = 1 << 32
				}
				return time.Duration(n) * time.Second
			}
		}
	}
	return 0
}

func (h *Handler) serveLock(rq *request) {
	r := rq.r
	t, ok := h.resolve(rq, r.URL.Path, accessRW)
	if !ok {
		return
	}
	res := t.res
	body, err := readBody(r.Body, int64(h.cfg.Limits.MaxXMLBody))
	if err != nil {
		http.Error(rq.w, err.Error(), http.StatusRequestEntityTooLarge)
		return
	}
	timeout := parseTimeout(r.Header.Get("Timeout"))

	if body == nil {
		// Refresh: the token comes from the If header.
		if !rq.hasIf {
			http.Error(rq.w, "lock refresh requires an If header", http.StatusBadRequest)
			return
		}
		var lk store.LockRecord
		found := false
		for tok := range rq.submitted {
			if l, err := h.locks.Refresh(tok, res.share.Name, res.rel, timeout); err == nil {
				if l.Principal != rq.p.Name {
					continue
				}
				lk, found = l, true
				break
			}
		}
		if !found {
			davError(rq.w, http.StatusPreconditionFailed, "<D:lock-token-matches-request-uri/>")
			return
		}
		h.writeLockResponse(rq, lk, http.StatusOK)
		return
	}

	li, err := parseLockInfo(body)
	if err != nil {
		http.Error(rq.w, "malformed LOCK body", http.StatusBadRequest)
		return
	}
	depth, ok := parseDepth(r.Header.Get("Depth"), depthInfinity)
	if !ok || depth == 1 {
		http.Error(rq.w, "Depth must be 0 or infinity", http.StatusBadRequest)
		return
	}
	if !h.evalIf(rq, res) {
		http.Error(rq.w, "precondition failed", http.StatusPreconditionFailed)
		return
	}
	created := false
	fi, err := res.stat()
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			h.fsError(rq, err)
			return
		}
		if res.isRoot() {
			h.fsError(rq, err)
			return
		}
		pfi, perr := res.parent().stat()
		if perr != nil || !pfi.IsDir() {
			http.Error(rq.w, "parent collection does not exist", http.StatusConflict)
			return
		}
		// Creating the empty resource changes the parent's membership.
		if !h.checkWrite(rq, res, lockTarget{res: res.parent()}) {
			return
		}
		created = true
		depth = 0
	} else if !fi.IsDir() {
		depth = 0
	}
	lk, err := h.locks.Create(res.share.Name, res.rel, depth, li.exclusive, li.ownerXML, rq.p.Name, timeout)
	if err != nil {
		if errors.Is(err, errLockConflict) {
			davError(rq.w, http.StatusLocked, "<D:no-conflicting-lock/>")
			return
		}
		h.fsError(rq, err)
		return
	}
	if created {
		f, err := res.share.Root.OpenFile(res.rel, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o666)
		if err != nil {
			_ = h.locks.Unlock(lk.Token, res.share.Name, res.rel)
			h.fsError(rq, err)
			return
		}
		f.Close()
	}
	rq.w.Header().Set("Lock-Token", "<"+lk.Token+">")
	code := http.StatusOK
	if created {
		code = http.StatusCreated
	}
	h.writeLockResponse(rq, lk, code)
}

func (h *Handler) writeLockResponse(rq *request, lk store.LockRecord, code int) {
	var b strings.Builder
	b.WriteString(`<?xml version="1.0" encoding="utf-8"?>` + "\n" + `<D:prop xmlns:D="DAV:"><D:lockdiscovery>`)
	writeActiveLock(&b, lk, resource{h.shares[lk.Share], lk.Root, rq.base})
	b.WriteString("</D:lockdiscovery></D:prop>\n")
	rq.w.Header().Set("Content-Type", `application/xml; charset="utf-8"`)
	rq.w.WriteHeader(code)
	rq.w.Write([]byte(b.String()))
}

func (h *Handler) serveUnlock(rq *request) {
	r := rq.r
	t, ok := h.resolve(rq, r.URL.Path, accessRW)
	if !ok {
		return
	}
	tok := strings.TrimSpace(r.Header.Get("Lock-Token"))
	if len(tok) < 3 || tok[0] != '<' || tok[len(tok)-1] != '>' {
		http.Error(rq.w, "missing or malformed Lock-Token header", http.StatusBadRequest)
		return
	}
	tok = tok[1 : len(tok)-1]
	lk, ok := h.locks.Get(tok)
	if !ok || lk.Share != t.res.share.Name || !relCovers(lk.Root, lk.Depth, t.res.rel) {
		davError(rq.w, http.StatusConflict, "<D:lock-token-matches-request-uri/>")
		return
	}
	if lk.Principal != rq.p.Name {
		http.Error(rq.w, "lock is owned by another user", http.StatusForbidden)
		return
	}
	if err := h.locks.Unlock(tok, t.res.share.Name, t.res.rel); err != nil {
		davError(rq.w, http.StatusConflict, "<D:lock-token-matches-request-uri/>")
		return
	}
	rq.w.WriteHeader(http.StatusNoContent)
}
