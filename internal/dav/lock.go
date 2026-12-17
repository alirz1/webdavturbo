package dav

import (
	"crypto/rand"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/alirz1/webdavturbo/internal/store"
)

// Lock errors.
var (
	errLockConflict = errors.New("conflicting lock")
	errNoSuchLock   = errors.New("no such lock")
)

const depthInfinity = -1

// LockManager keeps WebDAV write locks in memory and persists them.
type LockManager struct {
	mu         sync.Mutex
	locks      map[string]*store.LockRecord // by token
	st         *store.Store
	now        func() time.Time
	maxTimeout time.Duration
	defTimeout time.Duration
}

// NewLockManager loads persisted, unexpired locks.
func NewLockManager(st *store.Store, def, max time.Duration) (*LockManager, error) {
	m := &LockManager{locks: map[string]*store.LockRecord{}, st: st, now: time.Now, maxTimeout: max, defTimeout: def}
	recs, err := st.Locks()
	if err != nil {
		return nil, err
	}
	now := m.now()
	for i := range recs {
		l := recs[i]
		if now.After(l.Expires) {
			_ = st.DeleteLock(l.Token)
			continue
		}
		m.locks[l.Token] = &l
	}
	return m, nil
}

func newToken() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(err)
	}
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	return fmt.Sprintf("urn:uuid:%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

// relCovers reports whether a lock rooted at root with depth covers rel.
func relCovers(root string, depth int, rel string) bool {
	if root == rel {
		return true
	}
	if depth != depthInfinity {
		return false
	}
	return root == "" || strings.HasPrefix(rel, root+"/")
}

// relBelow reports whether rel is strictly below root.
func relBelow(rel, root string) bool {
	if rel == root {
		return false
	}
	return root == "" || strings.HasPrefix(rel, root+"/")
}

// purgeLocked removes expired locks; m.mu must be held.
func (m *LockManager) purgeLocked() {
	now := m.now()
	for t, l := range m.locks {
		if now.After(l.Expires) {
			delete(m.locks, t)
			_ = m.st.DeleteLock(t)
		}
	}
}

// Covering returns copies of the locks that cover share/rel.
func (m *LockManager) Covering(share, rel string) []store.LockRecord {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.purgeLocked()
	var out []store.LockRecord
	for _, l := range m.locks {
		if l.Share == share && relCovers(l.Root, l.Depth, rel) {
			out = append(out, *l)
		}
	}
	return out
}

// CoveringOrBelow returns locks covering share/rel or rooted below it.
func (m *LockManager) CoveringOrBelow(share, rel string) []store.LockRecord {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.purgeLocked()
	var out []store.LockRecord
	for _, l := range m.locks {
		if l.Share == share && (relCovers(l.Root, l.Depth, rel) || relBelow(l.Root, rel)) {
			out = append(out, *l)
		}
	}
	return out
}

// Get returns the lock with token, if any.
func (m *LockManager) Get(token string) (store.LockRecord, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.purgeLocked()
	l, ok := m.locks[token]
	if !ok {
		return store.LockRecord{}, false
	}
	return *l, true
}

func (m *LockManager) clampTimeout(d time.Duration) time.Duration {
	if d <= 0 {
		d = m.defTimeout
	}
	if d > m.maxTimeout {
		d = m.maxTimeout
	}
	return d
}

// Create adds a lock, failing with errLockConflict when an incompatible lock exists.
func (m *LockManager) Create(share, rel string, depth int, exclusive bool, ownerXML, principal string, timeout time.Duration) (store.LockRecord, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.purgeLocked()
	for _, l := range m.locks {
		if l.Share != share {
			continue
		}
		overlaps := relCovers(l.Root, l.Depth, rel) || (depth == depthInfinity && relBelow(l.Root, rel))
		if overlaps && (l.Exclusive || exclusive) {
			return store.LockRecord{}, errLockConflict
		}
	}
	timeout = m.clampTimeout(timeout)
	l := store.LockRecord{
		Token:     newToken(),
		Share:     share,
		Root:      rel,
		Depth:     depth,
		Exclusive: exclusive,
		OwnerXML:  ownerXML,
		Principal: principal,
		Timeout:   int64(timeout / time.Second),
		Expires:   m.now().Add(timeout),
	}
	if err := m.st.PutLock(l); err != nil {
		return store.LockRecord{}, err
	}
	m.locks[l.Token] = &l
	return l, nil
}

// Refresh extends the lock with token. It must cover share/rel.
func (m *LockManager) Refresh(token, share, rel string, timeout time.Duration) (store.LockRecord, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.purgeLocked()
	l, ok := m.locks[token]
	if !ok || l.Share != share || !relCovers(l.Root, l.Depth, rel) {
		return store.LockRecord{}, errNoSuchLock
	}
	timeout = m.clampTimeout(timeout)
	nl := *l
	nl.Timeout = int64(timeout / time.Second)
	nl.Expires = m.now().Add(timeout)
	if err := m.st.PutLock(nl); err != nil {
		return store.LockRecord{}, err
	}
	*l = nl
	return nl, nil
}

// Unlock removes the lock with token, which must cover share/rel.
func (m *LockManager) Unlock(token, share, rel string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.purgeLocked()
	l, ok := m.locks[token]
	if !ok || l.Share != share || !relCovers(l.Root, l.Depth, rel) {
		return errNoSuchLock
	}
	delete(m.locks, token)
	return m.st.DeleteLock(token)
}

// RemoveTree drops all locks rooted at or below share/rel (after DELETE or MOVE).
func (m *LockManager) RemoveTree(share, rel string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for t, l := range m.locks {
		if l.Share == share && (l.Root == rel || relBelow(l.Root, rel)) {
			delete(m.locks, t)
			_ = m.st.DeleteLock(t)
		}
	}
}

// ---- If header (RFC 4918 section 10.4) ----

type ifCondition struct {
	not   bool
	token string // state token (Coded-URL content)
	etag  string // entity tag including quotes, possibly W/
}

type ifList struct {
	resource string // tagged resource (raw URI) or "" for no-tag lists
	conds    []ifCondition
}

// parseIf parses an If header value.
func parseIf(s string) ([]ifList, error) {
	var lists []ifList
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, errors.New("empty If header")
	}
	tagged := s[0] == '<'
	cur := ""
	for len(s) > 0 {
		s = strings.TrimLeft(s, " \t")
		if s == "" {
			break
		}
		switch s[0] {
		case '<':
			if !tagged {
				return nil, errors.New("mixed tagged and untagged lists")
			}
			end := strings.IndexByte(s, '>')
			if end < 0 {
				return nil, errors.New("unterminated resource tag")
			}
			cur = s[1:end]
			s = s[end+1:]
			s = strings.TrimLeft(s, " \t")
			if s == "" || s[0] != '(' {
				return nil, errors.New("resource tag without list")
			}
		case '(':
			l, rest, err := parseIfList(s[1:])
			if err != nil {
				return nil, err
			}
			l.resource = cur
			lists = append(lists, l)
			s = rest
		default:
			return nil, errors.New("unexpected character in If header")
		}
	}
	if len(lists) == 0 {
		return nil, errors.New("no lists in If header")
	}
	return lists, nil
}

func parseIfList(s string) (ifList, string, error) {
	var l ifList
	for {
		s = strings.TrimLeft(s, " \t")
		if s == "" {
			return l, "", errors.New("unterminated list")
		}
		if s[0] == ')' {
			if len(l.conds) == 0 {
				return l, "", errors.New("empty list")
			}
			return l, s[1:], nil
		}
		c := ifCondition{}
		if len(s) >= 3 && strings.EqualFold(s[:3], "not") {
			c.not = true
			s = strings.TrimLeft(s[3:], " \t")
		}
		if s == "" {
			return l, "", errors.New("truncated condition")
		}
		switch s[0] {
		case '<':
			end := strings.IndexByte(s, '>')
			if end < 0 {
				return l, "", errors.New("unterminated state token")
			}
			c.token = s[1:end]
			s = s[end+1:]
		case '[':
			end := strings.IndexByte(s, ']')
			if end < 0 {
				return l, "", errors.New("unterminated entity tag")
			}
			c.etag = s[1:end]
			s = s[end+1:]
		default:
			return l, "", errors.New("bad condition")
		}
		l.conds = append(l.conds, c)
	}
}

// submittedTokens returns all state tokens named in the If header.
func submittedTokens(lists []ifList) map[string]bool {
	out := map[string]bool{}
	for _, l := range lists {
		for _, c := range l.conds {
			if c.token != "" && !c.not {
				out[c.token] = true
			}
		}
	}
	return out
}
