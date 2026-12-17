// Package durable makes uploaded files reach stable storage according to the
// configured durability mode, batching flushes per filesystem in "batch" mode.
package durable

import (
	"os"
	"sync"
	"time"

	"golang.org/x/sys/unix"

	"github.com/alirz1/webdavturbo/internal/config"
)

// Syncer flushes files. It is safe for concurrent use.
//
// In batch mode Sync returns at once and the filesystem is flushed with a single
// syncfs(2) at most one interval later, so a power cut can lose at most about one
// interval of acknowledged uploads, while clients never wait for the disk.
type Syncer struct {
	interval time.Duration
	mu       sync.Mutex
	pending  map[uint64]*os.File // filesystem device id -> an fd on it
	// Flushed is called after each batch flush (tests).
	Flushed func(err error)
}

// New returns a Syncer that runs one syncfs per filesystem every interval in batch mode.
func New(interval time.Duration) *Syncer {
	return &Syncer{interval: interval, pending: map[uint64]*os.File{}}
}

// Sync makes f durable according to mode. f must still be open.
func (s *Syncer) Sync(f *os.File, mode string) error {
	switch mode {
	case config.DurabilityNone:
		return nil
	case config.DurabilityStrict:
		return unix.Fdatasync(int(f.Fd()))
	}
	var st unix.Stat_t
	if err := unix.Fstat(int(f.Fd()), &st); err != nil {
		return err
	}
	dev := uint64(st.Dev)
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.pending[dev]; ok {
		return nil // a flush of this filesystem is already scheduled
	}
	dup, err := dupFile(f)
	if err != nil {
		return unix.Fdatasync(int(f.Fd()))
	}
	s.pending[dev] = dup
	time.AfterFunc(s.interval, func() { s.flush(dev) })
	return nil
}

func (s *Syncer) flush(dev uint64) {
	s.mu.Lock()
	fd := s.pending[dev]
	delete(s.pending, dev)
	s.mu.Unlock()
	if fd == nil {
		return
	}
	err := unix.Syncfs(int(fd.Fd()))
	fd.Close()
	if s.Flushed != nil {
		s.Flushed(err)
	}
}

// Close flushes all pending filesystems immediately (on shutdown).
func (s *Syncer) Close() {
	s.mu.Lock()
	devs := make([]uint64, 0, len(s.pending))
	for d := range s.pending {
		devs = append(devs, d)
	}
	s.mu.Unlock()
	for _, d := range devs {
		s.flush(d)
	}
}

func dupFile(f *os.File) (*os.File, error) {
	fd, err := unix.FcntlInt(f.Fd(), unix.F_DUPFD_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(fd), f.Name()), nil
}

// SyncDir flushes a directory entry change (after rename) in strict mode.
func SyncDir(d *os.File, mode string) error {
	if mode != config.DurabilityStrict || d == nil {
		return nil
	}
	return unix.Fsync(int(d.Fd()))
}
