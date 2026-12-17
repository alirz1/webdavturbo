package store

// Change index for sync tokens (RFC 6578 sync-collection and the tree
// endpoint's since= parameter).
//
// Layout, one bucket per share below "sync":
//
//	e/<rel>         -> seq(8) flags(1) deletedAt(8) etag      current state of a path
//	q/<seq(8)>      -> rel                                    paths ordered by last change
//	meta            -> epoch(16) last(8) floor(8)
//
// Every change gets a new, unique sequence number. A sync token names a
// sequence number: the changes since a token are the q entries after it.
// Deleted paths stay as tombstones until purged; tokens older than the purge
// floor are rejected so clients do a full resync.

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"strings"
	"time"

	bolt "go.etcd.io/bbolt"
)

var (
	bucketSync = []byte("sync")
	subEntries = []byte("e")
	subSeq     = []byte("q")
	keyMeta    = []byte("meta")
)

const (
	flagDir     = 1
	flagDeleted = 2
)

// SyncMeta describes a share's change index.
type SyncMeta struct {
	Epoch string // random id of this index; tokens from another epoch are invalid
	Last  uint64 // highest sequence number issued
	Floor uint64 // tokens below this are too old (tombstones purged)
}

// SyncEntry is the indexed state of one path.
type SyncEntry struct {
	Seq       uint64
	Dir       bool
	Deleted   bool
	DeletedAt time.Time
	ETag      string
}

// SyncUpdate records a change for SyncApply.
type SyncUpdate struct {
	Rel     string
	Dir     bool
	Deleted bool
	ETag    string
}

func encodeEntry(e SyncEntry) []byte {
	b := make([]byte, 17+len(e.ETag))
	binary.BigEndian.PutUint64(b, e.Seq)
	var f byte
	if e.Dir {
		f |= flagDir
	}
	if e.Deleted {
		f |= flagDeleted
	}
	b[8] = f
	if e.Deleted {
		binary.BigEndian.PutUint64(b[9:], uint64(e.DeletedAt.Unix()))
	}
	copy(b[17:], e.ETag)
	return b
}

func decodeEntry(b []byte) (SyncEntry, bool) {
	if len(b) < 17 {
		return SyncEntry{}, false
	}
	e := SyncEntry{Seq: binary.BigEndian.Uint64(b), Dir: b[8]&flagDir != 0, Deleted: b[8]&flagDeleted != 0, ETag: string(b[17:])}
	if e.Deleted {
		e.DeletedAt = time.Unix(int64(binary.BigEndian.Uint64(b[9:])), 0)
	}
	return e, true
}

func seqKey(n uint64) []byte {
	var k [8]byte
	binary.BigEndian.PutUint64(k[:], n)
	return k[:]
}

// shareBucket returns (creating when write is set) the sync bucket of a share.
func shareBucket(tx *bolt.Tx, share string, write bool) (*bolt.Bucket, error) {
	root := tx.Bucket(bucketSync)
	if root == nil {
		if !write {
			return nil, nil
		}
		var err error
		if root, err = tx.CreateBucket(bucketSync); err != nil {
			return nil, err
		}
	}
	b := root.Bucket([]byte(share))
	if b != nil || !write {
		return b, nil
	}
	b, err := root.CreateBucket([]byte(share))
	if err != nil {
		return nil, err
	}
	if _, err := b.CreateBucket(subEntries); err != nil {
		return nil, err
	}
	if _, err := b.CreateBucket(subSeq); err != nil {
		return nil, err
	}
	var epoch [8]byte
	if _, err := rand.Read(epoch[:]); err != nil {
		return nil, err
	}
	meta := make([]byte, 32)
	copy(meta, hex.EncodeToString(epoch[:]))
	return b, b.Put(keyMeta, meta)
}

func readMeta(b *bolt.Bucket) SyncMeta {
	v := b.Get(keyMeta)
	if len(v) < 32 {
		return SyncMeta{}
	}
	return SyncMeta{Epoch: string(v[:16]), Last: binary.BigEndian.Uint64(v[16:24]), Floor: binary.BigEndian.Uint64(v[24:32])}
}

func writeMeta(b *bolt.Bucket, m SyncMeta) error {
	v := make([]byte, 32)
	copy(v, m.Epoch)
	binary.BigEndian.PutUint64(v[16:], m.Last)
	binary.BigEndian.PutUint64(v[24:], m.Floor)
	return b.Put(keyMeta, v)
}

// SyncMeta returns the index metadata of a share, creating the index if needed.
func (s *Store) SyncMeta(share string) (SyncMeta, error) {
	var m SyncMeta
	err := s.db.View(func(tx *bolt.Tx) error {
		b, err := shareBucket(tx, share, false)
		if b != nil {
			m = readMeta(b)
		}
		return err
	})
	if err == nil && m.Epoch == "" {
		err = s.db.Update(func(tx *bolt.Tx) error {
			b, err := shareBucket(tx, share, true)
			if err == nil {
				m = readMeta(b)
			}
			return err
		})
	}
	return m, err
}

// SyncView runs fn with a lookup function over a consistent snapshot of the index.
func (s *Store) SyncView(share string, fn func(get func(rel string) (SyncEntry, bool)) error) error {
	return s.db.View(func(tx *bolt.Tx) error {
		b, err := shareBucket(tx, share, false)
		if err != nil {
			return err
		}
		if b == nil {
			return fn(func(string) (SyncEntry, bool) { return SyncEntry{}, false })
		}
		eb := b.Bucket(subEntries)
		return fn(func(rel string) (SyncEntry, bool) {
			v := eb.Get([]byte(rel))
			if v == nil {
				return SyncEntry{}, false
			}
			return decodeEntry(v)
		})
	})
}

// SyncApply records changes, giving each a new sequence number. It returns the
// last sequence number issued.
func (s *Store) SyncApply(share string, ups []SyncUpdate, now time.Time) (uint64, error) {
	var last uint64
	err := s.db.Update(func(tx *bolt.Tx) error {
		b, err := shareBucket(tx, share, true)
		if err != nil {
			return err
		}
		m := readMeta(b)
		eb, qb := b.Bucket(subEntries), b.Bucket(subSeq)
		for _, u := range ups {
			k := []byte(u.Rel)
			if old, ok := decodeEntry(eb.Get(k)); ok {
				if err := qb.Delete(seqKey(old.Seq)); err != nil {
					return err
				}
			}
			m.Last++
			e := SyncEntry{Seq: m.Last, Dir: u.Dir, Deleted: u.Deleted, ETag: u.ETag}
			if u.Deleted {
				e.DeletedAt = now
				e.ETag = ""
			}
			if err := eb.Put(k, encodeEntry(e)); err != nil {
				return err
			}
			if err := qb.Put(seqKey(m.Last), k); err != nil {
				return err
			}
		}
		last = m.Last
		return writeMeta(b, m)
	})
	return last, err
}

// under reports whether rel is prefix itself or below it ("" matches all).
func under(rel, prefix string) bool {
	return prefix == "" || rel == prefix || strings.HasPrefix(rel, prefix+"/")
}

// SyncLive calls fn for every non-deleted indexed path at or below prefix.
func (s *Store) SyncLive(share, prefix string, fn func(rel string, e SyncEntry) error) error {
	return s.db.View(func(tx *bolt.Tx) error {
		b, err := shareBucket(tx, share, false)
		if err != nil || b == nil {
			return err
		}
		c := b.Bucket(subEntries).Cursor()
		var k, v []byte
		if prefix == "" {
			k, v = c.First()
		} else {
			k, v = c.Seek([]byte(prefix))
		}
		// Keys below prefix are prefix itself, then (in byte order) names that start
		// with prefix followed by bytes below or above '/'; scan while the key
		// still starts with prefix.
		for ; k != nil && bytes.HasPrefix(k, []byte(prefix)); k, v = c.Next() {
			rel := string(k)
			if !under(rel, prefix) {
				continue
			}
			e, ok := decodeEntry(v)
			if !ok || e.Deleted {
				continue
			}
			if err := fn(rel, e); err != nil {
				return err
			}
		}
		return nil
	})
}

// ErrStop ends an iteration early without error.
var ErrStop = errors.New("stop")

// SyncChanges calls fn for each path changed after seq "after", up to and
// including upTo, in sequence order.
func (s *Store) SyncChanges(share string, after, upTo uint64, fn func(rel string, e SyncEntry) error) error {
	err := s.db.View(func(tx *bolt.Tx) error {
		b, err := shareBucket(tx, share, false)
		if err != nil || b == nil {
			return err
		}
		eb := b.Bucket(subEntries)
		c := b.Bucket(subSeq).Cursor()
		for k, v := c.Seek(seqKey(after + 1)); k != nil; k, v = c.Next() {
			if binary.BigEndian.Uint64(k) > upTo {
				break
			}
			e, ok := decodeEntry(eb.Get(v))
			if !ok {
				continue
			}
			if err := fn(string(v), e); err != nil {
				return err
			}
		}
		return nil
	})
	if errors.Is(err, ErrStop) {
		return nil
	}
	return err
}

// SyncPurge drops tombstones deleted before "before" and raises the floor so
// tokens that could miss those deletions are rejected.
func (s *Store) SyncPurge(share string, before time.Time) error {
	return s.db.Update(func(tx *bolt.Tx) error {
		b, err := shareBucket(tx, share, false)
		if err != nil || b == nil {
			return err
		}
		m := readMeta(b)
		eb, qb := b.Bucket(subEntries), b.Bucket(subSeq)
		var dead [][]byte
		c := eb.Cursor()
		for k, v := c.First(); k != nil; k, v = c.Next() {
			e, ok := decodeEntry(v)
			if ok && e.Deleted && e.DeletedAt.Before(before) {
				dead = append(dead, append([]byte(nil), k...))
				if e.Seq >= m.Floor {
					m.Floor = e.Seq + 1
				}
				if err := qb.Delete(seqKey(e.Seq)); err != nil {
					return err
				}
			}
		}
		for _, k := range dead {
			if err := eb.Delete(k); err != nil {
				return err
			}
		}
		if len(dead) == 0 {
			return nil
		}
		return writeMeta(b, m)
	})
}

// SyncReset deletes a share's index (for example when its path changes).
func (s *Store) SyncReset(share string) error {
	return s.db.Update(func(tx *bolt.Tx) error {
		root := tx.Bucket(bucketSync)
		if root == nil || root.Bucket([]byte(share)) == nil {
			return nil
		}
		return root.DeleteBucket([]byte(share))
	})
}
