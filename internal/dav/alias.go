package dav

import (
	"net/http"
	"net/url"
	"strings"
)

// ownCloud and Nextcloud clients (and rclone's owncloud/nextcloud vendors) expect
// the WebDAV tree below fixed prefixes. These aliases map them onto the normal
// share tree; responses use the prefix the client used.
//
//	/remote.php/webdav/...             -> /...
//	/remote.php/dav/files/{user}/...   -> /...
//	/remote.php/dav/uploads/{user}/... -> chunked upload area
//	/dav/files/{user}/..., /dav/uploads/{user}/... (only when no share is named "dav")

type aliasKind int

const (
	aliasNone aliasKind = iota
	aliasFiles
	aliasUploads
)

// matchAlias splits a decoded URL path into alias kind, the prefix to echo in
// hrefs, the user named in the prefix, and the remaining path (always starting with "/").
func (h *Handler) matchAlias(p string) (kind aliasKind, base, user, rest string) {
	cut := func(prefix string) (string, bool) {
		if p == prefix {
			return "/", true
		}
		if strings.HasPrefix(p, prefix+"/") {
			return p[len(prefix):], true
		}
		return "", false
	}
	if r, ok := cut("/remote.php/webdav"); ok {
		return aliasFiles, "/remote.php/webdav", "", r
	}
	var roots []string
	roots = append(roots, "/remote.php/dav")
	if h.shares["dav"] == nil {
		roots = append(roots, "/dav")
	}
	for _, root := range roots {
		for _, k := range []struct {
			seg  string
			kind aliasKind
		}{{"/files/", aliasFiles}, {"/uploads/", aliasUploads}} {
			pre := root + k.seg
			if !strings.HasPrefix(p, pre) {
				continue
			}
			u, after, _ := strings.Cut(p[len(pre):], "/")
			if u == "" {
				return aliasNone, "", "", p
			}
			return k.kind, pre + u, u, "/" + after
		}
	}
	return aliasNone, "", "", p
}

// applyAlias rewrites the request path for alias URLs. It returns false after
// writing an error response.
func (h *Handler) applyAlias(rq *request) bool {
	kind, base, user, rest := h.matchAlias(rq.r.URL.Path)
	if kind == aliasNone {
		return true
	}
	if strings.Contains(user, "\x00") {
		http.Error(rq.w, "bad path", http.StatusBadRequest)
		return false
	}
	rq.base = base
	rq.aliasUser = user
	rq.uploads = kind == aliasUploads
	u := *rq.r.URL
	u.Path = rest
	u.RawPath = ""
	r2 := rq.r.Clone(rq.r.Context())
	r2.URL = &u
	rq.r = r2
	return true
}

// localPath maps a path from a Destination or If header to a share path,
// accepting the same aliases as request URLs. ok is false for upload-area paths.
func (h *Handler) localPath(rq *request, p string) (string, bool) {
	kind, _, user, rest := h.matchAlias(p)
	switch kind {
	case aliasNone:
		return p, true
	case aliasFiles:
		if user != "" && (rq.p == nil || !strings.EqualFold(user, rq.p.Name)) {
			return "", false
		}
		return rest, true
	}
	return "", false
}

// headerURLPath extracts the decoded path from an absolute URL or absolute path.
func headerURLPath(v string) (string, bool) {
	u, err := url.Parse(strings.TrimSpace(v))
	if err != nil || u.Path == "" {
		return "", false
	}
	return u.Path, true
}
