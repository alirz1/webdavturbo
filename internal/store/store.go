// Package store persists dead properties, locks and checksums in a bbolt database.
package store

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	bolt "go.etcd.io/bbolt"
)

var (
	bucketProps = []byte("props")
	bucketLocks = []byte("locks")
	bucketSums  = []byte("sums")
)

// checksumFlushDelay is how long new checksums wait in memory before they are
// written in one transaction. Every bbolt commit costs two fdatasyncs, which
// on a NAS system partition of spinning disks take tens of milliseconds and
// serialise all writers; writing one commit per upload capped small-file
// uploads at a few dozen per second. The checksum cache is validated by size
// and mtime, so losing the last second of it in a crash only costs a rehash.
const (
	checksumFlushDelay = time.Second
	checksumMaxPending = 4096
)

// Store wraps the metadata database.
type Store struct {
	db *bolt.DB

	mu      sync.Mutex
	pending map[string]Checksum // checksums not yet written, by Key
	timer   *time.Timer
	closed  bool
	flushMu sync.Mutex // serialises checksum flushes with tree operations

	// anyProps is false while the props bucket is known to be empty, which
	// lets listings skip a read transaction per entry (dead properties are
	// rare: most clients never send PROPPATCH).
	anyProps atomic.Bool
}

// Open opens (or creates) the database in dir.
func Open(dir string) (*Store, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	db, err := bolt.Open(filepath.Join(dir, "webdavturbo.db"), 0o600, &bolt.Options{Timeout: 5 * time.Second})
	if err != nil {
		return nil, err
	}
	err = db.Update(func(tx *bolt.Tx) error {
		for _, b := range [][]byte{bucketProps, bucketLocks, bucketSums} {
			if _, err := tx.CreateBucketIfNotExists(b); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		db.Close()
		return nil, err
	}
	st := &Store{db: db, pending: map[string]Checksum{}}
	db.View(func(tx *bolt.Tx) error {
		k, _ := tx.Bucket(bucketProps).Cursor().First()
		st.anyProps.Store(k != nil)
		return nil
	})
	return st, nil
}

// Close writes pending checksums and closes the database.
func (s *Store) Close() error {
	s.Flush()
	s.mu.Lock()
	s.closed = true
	s.mu.Unlock()
	return s.db.Close()
}

// Key builds the key for a resource: share name, NUL, slash-separated relative path ("" for share root).
func Key(share, rel string) []byte {
	b := make([]byte, 0, len(share)+1+len(rel))
	b = append(b, share...)
	b = append(b, 0)
	b = append(b, rel...)
	return b
}

// Props maps a property name in Clark notation ("{ns}local") to its raw inner XML.
type Props map[string]string

// GetProps returns the dead properties of a resource (nil if none).
func (s *Store) GetProps(share, rel string) (Props, error) {
	if !s.anyProps.Load() {
		return nil, nil
	}
	var p Props
	err := s.db.View(func(tx *bolt.Tx) error {
		v := tx.Bucket(bucketProps).Get(Key(share, rel))
		if v == nil {
			return nil
		}
		return json.Unmarshal(v, &p)
	})
	return p, err
}

// PatchProps applies sets and removals atomically.
func (s *Store) PatchProps(share, rel string, set Props, remove []string) error {
	if len(set) > 0 {
		s.anyProps.Store(true)
	}
	return s.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket(bucketProps)
		k := Key(share, rel)
		p := Props{}
		if v := b.Get(k); v != nil {
			if err := json.Unmarshal(v, &p); err != nil {
				return err
			}
		}
		for n, v := range set {
			p[n] = v
		}
		for _, n := range remove {
			delete(p, n)
		}
		if len(p) == 0 {
			return b.Delete(k)
		}
		v, err := json.Marshal(p)
		if err != nil {
			return err
		}
		return b.Put(k, v)
	})
}

// Checksum is a stored content hash, valid while size and mtime are unchanged.
type Checksum struct {
	Size    int64  `json:"s"`
	MtimeNs int64  `json:"m"`
	SHA1    string `json:"sha1,omitempty"`
	MD5     string `json:"md5,omitempty"`
}

// PutChecksum records a checksum. It is kept in memory and written to the
// database with others at most checksumFlushDelay later (or on Close).
func (s *Store) PutChecksum(share, rel string, c Checksum) error {
	k := string(Key(share, rel))
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return bolt.ErrDatabaseNotOpen
	}
	s.pending[k] = c
	n := len(s.pending)
	if s.timer == nil {
		s.timer = time.AfterFunc(checksumFlushDelay, func() { s.Flush() })
	}
	s.mu.Unlock()
	if n >= checksumMaxPending {
		return s.Flush()
	}
	return nil
}

// Flush writes pending checksums in a single transaction.
func (s *Store) Flush() error {
	s.flushMu.Lock()
	defer s.flushMu.Unlock()
	return s.flushLocked()
}

func (s *Store) flushLocked() error {
	s.mu.Lock()
	if s.timer != nil {
		s.timer.Stop()
		s.timer = nil
	}
	if len(s.pending) == 0 || s.closed {
		s.mu.Unlock()
		return nil
	}
	// Snapshot: PutChecksum keeps writing to s.pending while the transaction
	// below runs without s.mu, so it must not iterate the live map.
	p := make(map[string]Checksum, len(s.pending))
	for k, c := range s.pending {
		p[k] = c
	}
	s.mu.Unlock()
	err := s.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket(bucketSums)
		for k, c := range p {
			v, err := json.Marshal(c)
			if err != nil {
				return err
			}
			if err := b.Put([]byte(k), v); err != nil {
				return err
			}
		}
		return nil
	})
	// Drop what was written, unless it was replaced meanwhile. Readers keep
	// seeing the pending copy until the commit is visible.
	s.mu.Lock()
	for k, c := range p {
		if cur, ok := s.pending[k]; ok && cur == c {
			delete(s.pending, k)
		}
	}
	if err != nil && len(s.pending) > 0 && s.timer == nil && !s.closed {
		s.timer = time.AfterFunc(checksumFlushDelay, func() { s.Flush() })
	}
	s.mu.Unlock()
	return err
}

// GetChecksum returns the checksum if it still matches size and mtime.
func (s *Store) GetChecksum(share, rel string, size, mtimeNs int64) (*Checksum, error) {
	s.mu.Lock()
	pc, ok := s.pending[string(Key(share, rel))]
	s.mu.Unlock()
	if ok {
		if pc.Size == size && pc.MtimeNs == mtimeNs {
			return &pc, nil
		}
		return nil, nil
	}
	var c *Checksum
	err := s.db.View(func(tx *bolt.Tx) error {
		v := tx.Bucket(bucketSums).Get(Key(share, rel))
		if v == nil {
			return nil
		}
		var x Checksum
		if err := json.Unmarshal(v, &x); err != nil {
			return err
		}
		if x.Size == size && x.MtimeNs == mtimeNs {
			c = &x
		}
		return nil
	})
	return c, err
}

// isUnder reports whether key k equals prefix p or lies below it (p + "/").
// The share root ("share\x00") contains everything in the share.
func isUnder(k, p []byte) bool {
	if !bytes.HasPrefix(k, p) {
		return false
	}
	if len(k) == len(p) || p[len(p)-1] == 0 {
		return true
	}
	return k[len(p)] == '/'
}

// dropPending forgets pending checksums under key prefix p.
func (s *Store) dropPending(p []byte) {
	s.mu.Lock()
	for k := range s.pending {
		if isUnder([]byte(k), p) {
			delete(s.pending, k)
		}
	}
	s.mu.Unlock()
}

// hasUnder reports whether props or checksums exist at or below any prefix.
// It lets the common case (a plain file with no metadata) skip a write
// transaction and its two fdatasyncs.
func (s *Store) hasUnder(prefixes ...[]byte) bool {
	found := false
	s.db.View(func(tx *bolt.Tx) error {
		for _, bn := range [][]byte{bucketProps, bucketSums} {
			c := tx.Bucket(bn).Cursor()
			for _, p := range prefixes {
				for k, _ := c.Seek(p); k != nil && bytes.HasPrefix(k, p); k, _ = c.Next() {
					if isUnder(k, p) {
						found = true
						return nil
					}
				}
			}
		}
		return nil
	})
	return found
}

// DeleteTree removes props and checksums of a resource and everything below it.
func (s *Store) DeleteTree(share, rel string) error {
	p := Key(share, rel)
	s.flushMu.Lock()
	defer s.flushMu.Unlock()
	s.dropPending(p)
	if !s.hasUnder(p) {
		return nil
	}
	return s.db.Update(func(tx *bolt.Tx) error {
		for _, bn := range [][]byte{bucketProps, bucketSums} {
			b := tx.Bucket(bn)
			c := b.Cursor()
			var del [][]byte
			for k, _ := c.Seek(p); k != nil && bytes.HasPrefix(k, p); k, _ = c.Next() {
				if isUnder(k, p) {
					del = append(del, append([]byte(nil), k...))
				}
			}
			for _, k := range del {
				if err := b.Delete(k); err != nil {
					return err
				}
			}
		}
		return nil
	})
}

// CopyTree copies props and checksums from src to dst (deleting the source
// entries when move is true). Existing entries under dst are removed first.
// Checksums stay valid only while size and mtime match, so copies that do not
// preserve mtime simply miss.
func (s *Store) CopyTree(srcShare, srcRel, dstShare, dstRel string, move bool) error {
	sp := Key(srcShare, srcRel)
	dp := Key(dstShare, dstRel)
	s.flushMu.Lock()
	defer s.flushMu.Unlock()
	if err := s.flushLocked(); err != nil {
		return err
	}
	if !s.hasUnder(sp, dp) {
		return nil
	}
	return s.db.Update(func(tx *bolt.Tx) error {
		for _, bn := range [][]byte{bucketProps, bucketSums} {
			b := tx.Bucket(bn)
			if err := deleteUnder(b, dp); err != nil {
				return err
			}
			type kv struct{ k, v []byte }
			var items []kv
			c := b.Cursor()
			for k, v := c.Seek(sp); k != nil && bytes.HasPrefix(k, sp); k, v = c.Next() {
				if isUnder(k, sp) {
					items = append(items, kv{append([]byte(nil), k...), append([]byte(nil), v...)})
				}
			}
			for _, it := range items {
				nk := Key(dstShare, rebase(string(it.k[len(srcShare)+1:]), srcRel, dstRel))
				if err := b.Put(nk, it.v); err != nil {
					return err
				}
				if move {
					if err := b.Delete(it.k); err != nil {
						return err
					}
				}
			}
		}
		return nil
	})
}

// rebase maps rel (equal to or below src) to the same position below dst.
func rebase(rel, src, dst string) string {
	suffix := rel[len(src):] // "" or "/child..." (or "child..." when src is the root)
	if src == "" && suffix != "" {
		suffix = "/" + suffix
	}
	if dst == "" {
		if len(suffix) > 0 && suffix[0] == '/' {
			return suffix[1:]
		}
		return suffix
	}
	return dst + suffix
}

func deleteUnder(b *bolt.Bucket, p []byte) error {
	c := b.Cursor()
	var del [][]byte
	for k, _ := c.Seek(p); k != nil && bytes.HasPrefix(k, p); k, _ = c.Next() {
		if isUnder(k, p) {
			del = append(del, append([]byte(nil), k...))
		}
	}
	for _, k := range del {
		if err := b.Delete(k); err != nil {
			return err
		}
	}
	return nil
}

// LockRecord is the persisted form of a WebDAV lock.
type LockRecord struct {
	Token     string    `json:"token"`
	Share     string    `json:"share"`
	Root      string    `json:"root"`  // relative path of the lock root
	Depth     int       `json:"depth"` // 0 or -1 (infinity)
	Exclusive bool      `json:"exclusive"`
	OwnerXML  string    `json:"owner,omitempty"`
	Principal string    `json:"principal"`
	Timeout   int64     `json:"timeout"` // seconds; 0 = infinite (capped by config)
	Expires   time.Time `json:"expires"`
}

// PutLock stores a lock.
func (s *Store) PutLock(l LockRecord) error {
	v, err := json.Marshal(l)
	if err != nil {
		return err
	}
	return s.db.Update(func(tx *bolt.Tx) error {
		return tx.Bucket(bucketLocks).Put([]byte(l.Token), v)
	})
}

// DeleteLock removes a lock.
func (s *Store) DeleteLock(token string) error {
	return s.db.Update(func(tx *bolt.Tx) error {
		return tx.Bucket(bucketLocks).Delete([]byte(token))
	})
}

// Locks returns all stored locks.
func (s *Store) Locks() ([]LockRecord, error) {
	var out []LockRecord
	err := s.db.View(func(tx *bolt.Tx) error {
		return tx.Bucket(bucketLocks).ForEach(func(k, v []byte) error {
			var l LockRecord
			if err := json.Unmarshal(v, &l); err != nil {
				return errors.Join(err, errors.New("corrupt lock record "+string(k)))
			}
			out = append(out, l)
			return nil
		})
	})
	return out, err
}
