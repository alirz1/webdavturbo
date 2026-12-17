package dav

import (
	"bytes"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"strings"
	"unicode/utf8"
)

const nsDAV = "DAV:"

// Extra namespaces understood by the server.
const (
	nsOC = "http://owncloud.org/ns"
	nsMS = "urn:schemas-microsoft-com:"
)

// pname is an XML qualified name.
type pname struct {
	Space, Local string
}

func (n pname) clark() string { return "{" + n.Space + "}" + n.Local }

func parseClark(s string) pname {
	if strings.HasPrefix(s, "{") {
		if i := strings.IndexByte(s, '}'); i > 0 {
			return pname{s[1:i], s[i+1:]}
		}
	}
	return pname{"", s}
}

var errXML = errors.New("malformed XML request body")

// readBody reads a request body up to limit bytes. Returns (nil, nil) for empty bodies.
func readBody(r io.Reader, limit int64) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > limit {
		return nil, errTooLarge
	}
	if len(bytes.TrimSpace(b)) == 0 {
		return nil, nil
	}
	return b, nil
}

var errTooLarge = errors.New("request body too large")

func newDecoder(b []byte) *xml.Decoder {
	d := xml.NewDecoder(bytes.NewReader(b))
	d.Strict = true
	// No entity map and no charset reader: DTD entities are not expanded and
	// non-UTF-8 documents are rejected.
	d.CharsetReader = func(label string, input io.Reader) (io.Reader, error) {
		if strings.EqualFold(label, "utf-8") || strings.EqualFold(label, "us-ascii") {
			return input, nil
		}
		return nil, fmt.Errorf("unsupported charset %q", label)
	}
	return d
}

// checkNamespaces rejects prefixed namespace declarations with an empty value
// (xmlns:p=""), which XML Namespaces 1.0 forbids but encoding/xml accepts.
func checkNamespaces(b []byte) error {
	d := newDecoder(b)
	for {
		t, err := d.RawToken()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return errXML
		}
		if se, ok := t.(xml.StartElement); ok {
			for _, a := range se.Attr {
				if a.Name.Space == "xmlns" && a.Value == "" {
					return errXML
				}
			}
		}
	}
}

// nextStart returns the next start element, skipping whitespace, comments and procinsts.
// It returns (nil, nil) at the matching end element of the current element.
func nextStart(d *xml.Decoder) (*xml.StartElement, error) {
	for {
		t, err := d.Token()
		if err != nil {
			return nil, err
		}
		switch v := t.(type) {
		case xml.StartElement:
			c := v.Copy()
			return &c, nil
		case xml.EndElement:
			return nil, nil
		case xml.CharData:
			if len(bytes.TrimSpace(v)) != 0 {
				return nil, errXML
			}
		case xml.Directive:
			return nil, errXML // no DTDs
		}
	}
}

// rootElement decodes up to the document element.
func rootElement(d *xml.Decoder) (*xml.StartElement, error) {
	for {
		t, err := d.Token()
		if err != nil {
			return nil, errXML
		}
		switch v := t.(type) {
		case xml.StartElement:
			c := v.Copy()
			return &c, nil
		case xml.CharData:
			if len(bytes.TrimSpace(v)) != 0 {
				return nil, errXML
			}
		case xml.Directive:
			return nil, errXML
		}
	}
}

// innerXML serializes the content of the current element (whose start was just read)
// in a self-contained form: every element declares its own default namespace.
func innerXML(d *xml.Decoder) (string, error) {
	var b strings.Builder
	depth := 0
	for {
		t, err := d.Token()
		if err != nil {
			return "", errXML
		}
		switch v := t.(type) {
		case xml.StartElement:
			depth++
			b.WriteByte('<')
			b.WriteString(v.Name.Local)
			if v.Name.Space != "" {
				b.WriteString(` xmlns="`)
				xmlEscape(&b, v.Name.Space)
				b.WriteByte('"')
			} else {
				b.WriteString(` xmlns=""`)
			}
			for _, a := range v.Attr {
				if a.Name.Space == "xmlns" || a.Name.Local == "xmlns" {
					continue
				}
				if a.Name.Space != "" {
					continue // namespaced attributes are dropped
				}
				b.WriteByte(' ')
				b.WriteString(a.Name.Local)
				b.WriteString(`="`)
				xmlEscape(&b, a.Value)
				b.WriteByte('"')
			}
			b.WriteByte('>')
		case xml.EndElement:
			if depth == 0 {
				return b.String(), nil
			}
			depth--
			b.WriteString("</")
			b.WriteString(v.Name.Local)
			b.WriteByte('>')
		case xml.CharData:
			xmlEscape(&b, string(v))
		case xml.Directive:
			return "", errXML
		}
	}
}

// textContent returns the concatenated character data of the current element.
func textContent(d *xml.Decoder) (string, error) {
	var b strings.Builder
	depth := 0
	for {
		t, err := d.Token()
		if err != nil {
			return "", errXML
		}
		switch v := t.(type) {
		case xml.StartElement:
			depth++
		case xml.EndElement:
			if depth == 0 {
				return b.String(), nil
			}
			depth--
		case xml.CharData:
			b.Write(v)
		}
	}
}

// propfindReq is a parsed PROPFIND body.
type propfindReq struct {
	allprop  bool
	propname bool
	props    []pname // prop list, or include list with allprop
}

func parsePropfind(body []byte) (*propfindReq, error) {
	if body == nil {
		return &propfindReq{allprop: true}, nil
	}
	if err := checkNamespaces(body); err != nil {
		return nil, err
	}
	d := newDecoder(body)
	root, err := rootElement(d)
	if err != nil {
		return nil, err
	}
	if root.Name.Space != nsDAV || root.Name.Local != "propfind" {
		return nil, errXML
	}
	req := &propfindReq{}
	kinds := 0
	for {
		el, err := nextStart(d)
		if err != nil {
			return nil, errXML
		}
		if el == nil {
			break
		}
		if el.Name.Space != nsDAV {
			if err := d.Skip(); err != nil {
				return nil, errXML
			}
			continue
		}
		switch el.Name.Local {
		case "allprop":
			req.allprop = true
			kinds++
			if err := d.Skip(); err != nil {
				return nil, errXML
			}
		case "propname":
			req.propname = true
			kinds++
			if err := d.Skip(); err != nil {
				return nil, errXML
			}
		case "prop", "include":
			if el.Name.Local == "prop" {
				kinds++
			}
			for {
				p, err := nextStart(d)
				if err != nil {
					return nil, errXML
				}
				if p == nil {
					break
				}
				req.props = append(req.props, pname{p.Name.Space, p.Name.Local})
				if err := d.Skip(); err != nil {
					return nil, errXML
				}
			}
		default:
			if err := d.Skip(); err != nil {
				return nil, errXML
			}
		}
	}
	if kinds != 1 {
		return nil, errXML
	}
	return req, nil
}

// patchOp is one property change of a PROPPATCH.
type patchOp struct {
	remove bool
	name   pname
	value  string // inner XML for set
	text   string // character data for set
}

func parseProppatch(body []byte) ([]patchOp, error) {
	if body == nil {
		return nil, errXML
	}
	if err := checkNamespaces(body); err != nil {
		return nil, err
	}
	d := newDecoder(body)
	root, err := rootElement(d)
	if err != nil {
		return nil, err
	}
	if root.Name.Space != nsDAV || root.Name.Local != "propertyupdate" {
		return nil, errXML
	}
	var ops []patchOp
	for {
		el, err := nextStart(d)
		if err != nil {
			return nil, errXML
		}
		if el == nil {
			break
		}
		if el.Name.Space != nsDAV || (el.Name.Local != "set" && el.Name.Local != "remove") {
			if err := d.Skip(); err != nil {
				return nil, errXML
			}
			continue
		}
		remove := el.Name.Local == "remove"
		for {
			pr, err := nextStart(d)
			if err != nil {
				return nil, errXML
			}
			if pr == nil {
				break
			}
			if pr.Name.Space != nsDAV || pr.Name.Local != "prop" {
				if err := d.Skip(); err != nil {
					return nil, errXML
				}
				continue
			}
			for {
				p, err := nextStart(d)
				if err != nil {
					return nil, errXML
				}
				if p == nil {
					break
				}
				op := patchOp{remove: remove, name: pname{p.Name.Space, p.Name.Local}}
				if remove {
					if err := d.Skip(); err != nil {
						return nil, errXML
					}
				} else {
					v, err := innerXML(d)
					if err != nil {
						return nil, err
					}
					op.value = v
					op.text = xmlUnescapeText(v)
				}
				ops = append(ops, op)
			}
		}
	}
	if len(ops) == 0 {
		return nil, errXML
	}
	return ops, nil
}

// xmlUnescapeText returns the text of a serialized fragment that holds only character data.
func xmlUnescapeText(s string) string {
	if strings.ContainsRune(s, '<') {
		return ""
	}
	r := strings.NewReplacer("&lt;", "<", "&gt;", ">", "&quot;", `"`, "&#39;", "'", "&amp;", "&", "&#x9;", "\t", "&#xA;", "\n", "&#xD;", "\r")
	return r.Replace(s)
}

// lockInfo is a parsed LOCK body.
type lockInfo struct {
	exclusive bool
	ownerXML  string
}

func parseLockInfo(body []byte) (*lockInfo, error) {
	if err := checkNamespaces(body); err != nil {
		return nil, err
	}
	d := newDecoder(body)
	root, err := rootElement(d)
	if err != nil {
		return nil, err
	}
	if root.Name.Space != nsDAV || root.Name.Local != "lockinfo" {
		return nil, errXML
	}
	li := &lockInfo{}
	var haveScope, haveType bool
	for {
		el, err := nextStart(d)
		if err != nil {
			return nil, errXML
		}
		if el == nil {
			break
		}
		if el.Name.Space != nsDAV {
			if err := d.Skip(); err != nil {
				return nil, errXML
			}
			continue
		}
		switch el.Name.Local {
		case "lockscope":
			c, err := nextStart(d)
			if err != nil || c == nil || c.Name.Space != nsDAV {
				return nil, errXML
			}
			switch c.Name.Local {
			case "exclusive":
				li.exclusive = true
			case "shared":
			default:
				return nil, errXML
			}
			haveScope = true
			if err := d.Skip(); err != nil { // c
				return nil, errXML
			}
			if err := d.Skip(); err != nil { // lockscope
				return nil, errXML
			}
		case "locktype":
			c, err := nextStart(d)
			if err != nil || c == nil || c.Name.Space != nsDAV || c.Name.Local != "write" {
				return nil, errXML
			}
			haveType = true
			if err := d.Skip(); err != nil {
				return nil, errXML
			}
			if err := d.Skip(); err != nil {
				return nil, errXML
			}
		case "owner":
			v, err := innerXML(d)
			if err != nil {
				return nil, err
			}
			li.ownerXML = v
		default:
			if err := d.Skip(); err != nil {
				return nil, errXML
			}
		}
	}
	if !haveScope || !haveType {
		return nil, errXML
	}
	return li, nil
}

// xmlEscape writes s with XML special characters escaped. Characters that are
// not allowed in XML 1.0 (and invalid UTF-8) are replaced with U+FFFD.
func xmlEscape(b *strings.Builder, s string) {
	last := 0
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		var esc string
		switch {
		case r == '<':
			esc = "&lt;"
		case r == '>':
			esc = "&gt;"
		case r == '&':
			esc = "&amp;"
		case r == '"':
			esc = "&quot;"
		case r == '\'':
			esc = "&#39;"
		case r == '\r':
			esc = "&#xD;"
		case r == '\t' || r == '\n':
		case r < 0x20 || r == 0xFFFE || r == 0xFFFF || (r == utf8.RuneError && size == 1):
			esc = "\uFFFD"
		}
		if esc != "" {
			b.WriteString(s[last:i])
			b.WriteString(esc)
			last = i + size
		}
		i += size
	}
	b.WriteString(s[last:])
}

func xmlEsc(s string) string {
	var b strings.Builder
	xmlEscape(&b, s)
	return b.String()
}
