package dav

import (
	"fmt"
	"io/fs"
	"mime"
	"net/http"
	"path"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/alirz1/webdavturbo/internal/store"
)

// Live property names.
var (
	pCreationDate  = pname{nsDAV, "creationdate"}
	pDisplayName   = pname{nsDAV, "displayname"}
	pContentLength = pname{nsDAV, "getcontentlength"}
	pContentType   = pname{nsDAV, "getcontenttype"}
	pETag          = pname{nsDAV, "getetag"}
	pLastModified  = pname{nsDAV, "getlastmodified"}
	pResourceType  = pname{nsDAV, "resourcetype"}
	pLockDiscovery = pname{nsDAV, "lockdiscovery"}
	pSupportedLock = pname{nsDAV, "supportedlock"}
	pQuotaAvail    = pname{nsDAV, "quota-available-bytes"}
	pQuotaUsed     = pname{nsDAV, "quota-used-bytes"}
	pOCChecksums   = pname{nsOC, "checksums"}
	pOCFileID      = pname{nsOC, "fileid"}
	pOCID          = pname{nsOC, "id"}
	pOCSize        = pname{nsOC, "size"}
	pMSLastMod     = pname{nsMS, "Win32LastModifiedTime"}
	pSyncToken     = pname{nsDAV, "sync-token"}
	pReportSet     = pname{nsDAV, "supported-report-set"}
)

// allpropNames are returned for allprop (RFC 4918 9.1; quota and oc: props are excluded).
var allpropNames = []pname{pCreationDate, pDisplayName, pContentLength, pContentType, pETag, pLastModified, pResourceType, pLockDiscovery, pSupportedLock}

// liveProps is the set of computed properties.
var liveProps = map[pname]bool{
	pCreationDate: true, pDisplayName: true, pContentLength: true, pContentType: true,
	pETag: true, pLastModified: true, pResourceType: true, pLockDiscovery: true,
	pSupportedLock: true, pQuotaAvail: true, pQuotaUsed: true, pOCChecksums: true,
	pOCFileID: true, pOCID: true, pOCSize: true, pSyncToken: true, pReportSet: true,
}

// writableLive are live properties a client may set with PROPPATCH (mapped to the mtime).
var writableLive = map[pname]bool{pLastModified: true}

// etagFor returns a strong ETag derived from size and modification time.
func etagFor(fi fs.FileInfo) string {
	return fmt.Sprintf(`"%x-%x"`, fi.ModTime().UnixNano(), fi.Size())
}

func inode(fi fs.FileInfo) uint64 {
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		return st.Ino
	}
	return 0
}

func contentType(name string) string {
	if t := mime.TypeByExtension(path.Ext(name)); t != "" {
		return t
	}
	return "application/octet-stream"
}

// propValue is one rendered property.
type propValue struct {
	name  pname
	inner string // serialized content (already escaped)
}

// propCtx gives property rendering what it needs.
type propCtx struct {
	h      *Handler
	res    resource
	root   bool
	fi     fs.FileInfo
	dead   store.Props
	loaded bool
}

func (c *propCtx) deadProps() store.Props {
	if !c.loaded && !c.root {
		c.loaded = true
		c.dead, _ = c.h.store.GetProps(c.res.share.Name, c.res.rel)
	}
	return c.dead
}

// get renders a property; ok is false when it does not exist on the resource.
func (c *propCtx) get(n pname) (string, bool) {
	fi := c.fi
	dir := c.root || fi.IsDir()
	switch n {
	case pResourceType:
		if dir {
			return "<D:collection/>", true
		}
		return "", true
	case pDisplayName:
		if c.root {
			return "", true
		}
		return xmlEsc(c.res.base()), true
	case pLastModified:
		return fi.ModTime().UTC().Format(http.TimeFormat), true
	case pCreationDate:
		return fi.ModTime().UTC().Format(time.RFC3339), true
	case pETag:
		if c.root {
			return "", false
		}
		return xmlEsc(etagFor(fi)), true
	case pContentLength:
		if dir {
			return "", false
		}
		return strconv.FormatInt(fi.Size(), 10), true
	case pContentType:
		if dir {
			return "", false
		}
		return xmlEsc(contentType(fi.Name())), true
	case pSupportedLock:
		if c.root {
			return "", false
		}
		return "<D:lockentry><D:lockscope><D:exclusive/></D:lockscope><D:locktype><D:write/></D:locktype></D:lockentry>" +
			"<D:lockentry><D:lockscope><D:shared/></D:lockscope><D:locktype><D:write/></D:locktype></D:lockentry>", true
	case pLockDiscovery:
		if c.root {
			return "", false
		}
		return c.h.lockDiscovery(c.res), true
	case pQuotaAvail, pQuotaUsed:
		if !dir || c.root {
			return "", false
		}
		avail, used := c.h.quotaFor(c.res.share)
		if avail < 0 {
			return "", false
		}
		if n == pQuotaAvail {
			return strconv.FormatInt(avail, 10), true
		}
		return strconv.FormatInt(used, 10), true
	case pOCFileID, pOCID:
		if c.root {
			return "", false
		}
		return strconv.FormatUint(inode(fi), 10), true
	case pReportSet:
		if c.root || !dir {
			return "", false
		}
		return "<D:supported-report><D:report><D:sync-collection/></D:report></D:supported-report>", true
	case pSyncToken:
		if c.root || !dir {
			return "", false
		}
		m, err := c.h.store.SyncMeta(c.res.share.Name)
		if err != nil {
			return "", false
		}
		return xmlEsc(syncToken(m.Epoch, m.Last)), true
	case pOCSize:
		if dir {
			return "", false
		}
		return strconv.FormatInt(fi.Size(), 10), true
	case pOCChecksums:
		if dir {
			return "", false
		}
		cs, _ := c.h.store.GetChecksum(c.res.share.Name, c.res.rel, fi.Size(), fi.ModTime().UnixNano())
		if cs == nil || (cs.SHA1 == "" && cs.MD5 == "") {
			return "", false
		}
		var parts []string
		if cs.SHA1 != "" {
			parts = append(parts, "SHA1:"+cs.SHA1)
		}
		if cs.MD5 != "" {
			parts = append(parts, "MD5:"+cs.MD5)
		}
		return "<oc:checksum>" + strings.Join(parts, " ") + "</oc:checksum>", true
	}
	if c.root {
		return "", false
	}
	if v, ok := c.deadProps()[n.clark()]; ok {
		return v, true
	}
	return "", false
}

// names lists the properties present on the resource (for propname/allprop).
func (c *propCtx) names(all bool) []pname {
	var out []pname
	list := allpropNames
	if !all {
		list = []pname{pCreationDate, pDisplayName, pContentLength, pContentType, pETag, pLastModified, pResourceType, pLockDiscovery, pSupportedLock, pQuotaAvail, pQuotaUsed, pReportSet, pSyncToken}
	}
	for _, n := range list {
		if _, ok := c.get(n); ok {
			out = append(out, n)
		}
	}
	dead := c.deadProps()
	keys := make([]string, 0, len(dead))
	for k := range dead {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		out = append(out, parseClark(k))
	}
	return out
}

// renderProp writes one property element.
func renderProp(b *strings.Builder, n pname, inner string, emptyOnly bool) {
	switch n.Space {
	case nsDAV:
		b.WriteString("<D:")
		b.WriteString(n.Local)
	case nsOC:
		b.WriteString("<oc:")
		b.WriteString(n.Local)
	case "":
		b.WriteByte('<')
		b.WriteString(n.Local)
		b.WriteString(` xmlns=""`)
	default:
		b.WriteString("<X:")
		b.WriteString(n.Local)
		b.WriteString(` xmlns:X="`)
		xmlEscape(b, n.Space)
		b.WriteByte('"')
	}
	if emptyOnly || inner == "" {
		b.WriteString("/>")
		return
	}
	b.WriteByte('>')
	b.WriteString(inner)
	b.WriteString("</")
	switch n.Space {
	case nsDAV:
		b.WriteString("D:")
	case nsOC:
		b.WriteString("oc:")
	case "":
	default:
		b.WriteString("X:")
	}
	b.WriteString(n.Local)
	b.WriteByte('>')
}

// validXMLName reports whether s is usable as an element local name.
func validXMLName(s string) bool {
	if s == "" {
		return false
	}
	for i, r := range s {
		ok := r == '_' || r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r > 0x7f
		if i > 0 {
			ok = ok || r == '-' || r == '.' || r >= '0' && r <= '9'
		}
		if !ok {
			return false
		}
	}
	return true
}

// lockDiscovery renders the active locks covering res.
func (h *Handler) lockDiscovery(res resource) string {
	locks := h.locks.Covering(res.share.Name, res.rel)
	var b strings.Builder
	for _, l := range locks {
		writeActiveLock(&b, l, resource{res.share, l.Root, res.prefix})
	}
	return b.String()
}

func writeActiveLock(b *strings.Builder, l store.LockRecord, root resource) {
	b.WriteString("<D:activelock><D:locktype><D:write/></D:locktype><D:lockscope>")
	if l.Exclusive {
		b.WriteString("<D:exclusive/>")
	} else {
		b.WriteString("<D:shared/>")
	}
	b.WriteString("</D:lockscope><D:depth>")
	if l.Depth == depthInfinity {
		b.WriteString("infinity")
	} else {
		b.WriteString("0")
	}
	b.WriteString("</D:depth>")
	if l.OwnerXML != "" {
		b.WriteString("<D:owner>")
		b.WriteString(l.OwnerXML)
		b.WriteString("</D:owner>")
	}
	remaining := int64(time.Until(l.Expires) / time.Second)
	if remaining < 0 {
		remaining = 0
	}
	fmt.Fprintf(b, "<D:timeout>Second-%d</D:timeout>", remaining)
	b.WriteString("<D:locktoken><D:href>")
	xmlEscape(b, l.Token)
	b.WriteString("</D:href></D:locktoken><D:lockroot><D:href>")
	dir := false
	if fi, err := root.stat(); err == nil {
		dir = fi.IsDir()
	}
	xmlEscape(b, root.href(dir))
	b.WriteString("</D:href></D:lockroot></D:activelock>")
}
