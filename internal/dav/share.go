package dav

import (
	"errors"
	"io/fs"
	"net/url"
	"os"
	"path"
	"strings"
	"unicode/utf8"

	"golang.org/x/text/unicode/norm"

	"github.com/alirz1/webdavturbo/internal/auth"
	"github.com/alirz1/webdavturbo/internal/config"
)

// Share is a served directory.
type Share struct {
	Name string
	Path string
	Cfg  config.Share
	Root *os.Root
}

// Access levels.
type access int

const (
	accessNone access = iota
	accessRO
	accessRW
)

// uploadTempPrefix marks in-progress uploads; such files are hidden.
const uploadTempPrefix = ".webdavturbo-upload-"

// systemNames are Synology system folders that are never listed or served.
var systemNames = map[string]bool{
	"@eaDir":                    true,
	"#recycle":                  true,
	"#snapshot":                 true,
	"@tmp":                      true,
	"@sharebin":                 true,
	".SynologyWorkingDirectory": true,
	"@SynoResource":             true,
	"@SynoEAStream":             true,
	".@__thumb":                 true,
	"@Recycle":                  true,
	".webdavturbo":              true,
}

// isHiddenName reports names that must never be visible or addressable.
func isHiddenName(name string) bool {
	return systemNames[name] || strings.HasPrefix(name, uploadTempPrefix)
}

// isJunkName reports macOS metadata files.
func isJunkName(name string) bool {
	return name == ".DS_Store" || strings.HasPrefix(name, "._")
}

// errBadPath is returned for paths that are malformed or unsafe.
var errBadPath = errors.New("bad path")

// errHidden is returned for paths that address hidden system names.
var errHidden = errors.New("hidden path")

// splitPath validates and splits a decoded URL path into share name and relative path.
// "/" yields ("", "", nil): the server root.
func splitPath(p string) (share, rel string, err error) {
	if p == "" || p[0] != '/' || !utf8.ValidString(p) || strings.ContainsRune(p, 0) || strings.ContainsRune(p, '\\') {
		return "", "", errBadPath
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == "." || seg == ".." {
			return "", "", errBadPath
		}
	}
	c := path.Clean(p)
	if c == "/" {
		return "", "", nil
	}
	c = c[1:]
	share, rel, _ = strings.Cut(c, "/")
	for _, seg := range strings.Split(rel, "/") {
		if seg != "" && isHiddenName(seg) {
			return "", "", errHidden
		}
	}
	return share, rel, nil
}

// resource identifies a path inside a share. rel is "" for the share root.
type resource struct {
	share  *Share
	rel    string
	prefix string // URL prefix the client used (ownCloud/Nextcloud aliases), "" normally
}

// fsName returns the name to pass to os.Root ("." for the share root).
func (r resource) fsName() string {
	if r.rel == "" {
		return "."
	}
	return r.rel
}

// isRoot reports whether r is the share root.
func (r resource) isRoot() bool { return r.rel == "" }

// parent returns the parent resource. The share root is its own parent.
func (r resource) parent() resource {
	if r.rel == "" {
		return r
	}
	d := path.Dir(r.rel)
	if d == "." {
		d = ""
	}
	return resource{r.share, d, r.prefix}
}

// base returns the last path element (the share name for the root).
func (r resource) base() string {
	if r.rel == "" {
		return r.share.Name
	}
	return path.Base(r.rel)
}

// child returns the resource for name below r.
func (r resource) child(name string) resource {
	if r.rel == "" {
		return resource{r.share, name, r.prefix}
	}
	return resource{r.share, r.rel + "/" + name, r.prefix}
}

// isAncestorOf reports whether r is a strict ancestor of o.
func (r resource) isAncestorOf(o resource) bool {
	if r.share != o.share || r.rel == o.rel {
		return false
	}
	return r.rel == "" || strings.HasPrefix(o.rel, r.rel+"/")
}

// href returns the escaped URL path; collections end with "/".
func (r resource) href(dir bool) string {
	p := r.prefix + "/" + r.share.Name
	if r.rel != "" {
		p += "/" + r.rel
	}
	return escapePath(p, dir)
}

func escapePath(p string, dir bool) string {
	u := (&url.URL{Path: p}).EscapedPath()
	if dir && !strings.HasSuffix(u, "/") {
		u += "/"
	}
	return u
}

// stat returns Lstat-like info but follows symlinks that stay inside the share.
func (r resource) stat() (fs.FileInfo, error) {
	return r.share.Root.Stat(r.fsName())
}

// resolveUnicode returns r adjusted to an existing on-disk spelling when the
// requested path does not exist but an NFC or NFD variant does (macOS clients
// send NFD names; Windows and Linux use NFC).
func (r resource) resolveUnicode() resource {
	if r.rel == "" || isASCII(r.rel) {
		return r
	}
	if _, err := r.share.Root.Lstat(r.rel); err == nil {
		return r
	}
	for _, f := range []norm.Form{norm.NFC, norm.NFD} {
		alt := f.String(r.rel)
		if alt == r.rel {
			continue
		}
		if _, err := r.share.Root.Lstat(alt); err == nil {
			return resource{r.share, alt, r.prefix}
		}
	}
	// parent exists under another form: keep the leaf as NFC for new files
	p := r.parent()
	if p.rel != "" {
		rp := p.resolveUnicode()
		if rp.rel != p.rel {
			return rp.child(norm.NFC.String(r.base()))
		}
	}
	return resource{r.share, norm.NFC.String(r.rel), r.prefix}
}

func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return false
		}
	}
	return true
}

// shareAccess computes the access a principal has on a share.
func shareAccess(p *auth.Principal, s *Share, groups *auth.GroupResolver) access {
	if p.IsAnonymous() {
		if s.Cfg.Anonymous {
			return accessRO
		}
		return accessNone
	}
	if len(p.Shares) > 0 && !contains(p.Shares, s.Name) {
		return accessNone
	}
	lvl := accessNone
	if matchAny(p.Name, s.Cfg.Access.RW, groups) {
		lvl = accessRW
	} else if matchAny(p.Name, s.Cfg.Access.RO, groups) || s.Cfg.Anonymous {
		lvl = accessRO
	}
	if lvl == accessRW && (s.Cfg.ReadOnly || p.ReadOnly) {
		lvl = accessRO
	}
	return lvl
}

func matchAny(name string, list []string, groups *auth.GroupResolver) bool {
	for _, e := range list {
		switch {
		case e == "*":
			return true
		case strings.HasPrefix(e, "@"):
			if groups != nil && groups.InGroup(name, e[1:]) {
				return true
			}
		case e == name:
			return true
		}
	}
	return false
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}
