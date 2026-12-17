package dav

import (
	"crypto/md5"
	"crypto/sha1"
	"encoding/hex"
	"hash"
	"io"
	"os"
	"sync"

	"golang.org/x/sys/unix"
)

const (
	ioBufSize = 1 << 20
	pipeDepth = 4 // buffers in flight per upload (see copyHashed)
)

var bufPool = sync.Pool{New: func() any { b := make([]byte, ioBufSize); return &b }}

// sums holds hex digests.
type sums struct {
	SHA1 string
	MD5  string
}

type chunk struct {
	b  []byte
	wg *sync.WaitGroup
}

// copyHashed copies src to dst while hashing in parallel: one goroutine writes,
// one goroutine per algorithm hashes, and the caller keeps reading into the next
// buffer, so disk writes, hashing and network reads overlap.
func copyHashed(dst io.Writer, src io.Reader, algos []string) (int64, sums, error) {
	var hs []hash.Hash
	var names []string
	for _, a := range algos {
		switch a {
		case "sha1":
			hs = append(hs, sha1.New())
		case "md5":
			hs = append(hs, md5.New())
		default:
			continue
		}
		names = append(names, a)
	}
	type stage struct {
		ch  chan chunk
		mu  sync.Mutex
		err error
	}
	stages := make([]*stage, 1+len(hs))
	var all sync.WaitGroup
	for i := range stages {
		st := &stage{ch: make(chan chunk, pipeDepth)}
		stages[i] = st
		all.Add(1)
		go func(i int) {
			defer all.Done()
			var failed bool
			for c := range st.ch {
				if !failed {
					if i == 0 {
						if _, err := dst.Write(c.b); err != nil {
							failed = true
							st.mu.Lock()
							st.err = err
							st.mu.Unlock()
						}
					} else {
						hs[i-1].Write(c.b)
					}
				}
				c.wg.Done()
			}
		}(i)
	}
	writeErr := func() error {
		stages[0].mu.Lock()
		defer stages[0].mu.Unlock()
		return stages[0].err
	}
	closeAll := func() {
		for _, st := range stages {
			close(st.ch)
		}
		all.Wait()
	}

	// pipeDepth buffers are in flight, so a short stall in the disk writer
	// (a filesystem commit, writeback throttling) does not stop reading from
	// the socket and close the client's TCP window.
	var bufs [pipeDepth]*[]byte
	var pend [pipeDepth]*sync.WaitGroup
	defer func() {
		for _, b := range bufs {
			if b != nil {
				bufPool.Put(b)
			}
		}
	}()
	var total int64
	var rerr error
	for i := 0; ; i = (i + 1) % pipeDepth {
		if pend[i] != nil {
			pend[i].Wait()
			pend[i] = nil
			if writeErr() != nil {
				break
			}
		}
		if bufs[i] == nil {
			bufs[i] = bufPool.Get().(*[]byte)
		}
		n, err := io.ReadFull(src, *bufs[i])
		if n > 0 {
			total += int64(n)
			wg := &sync.WaitGroup{}
			wg.Add(len(stages))
			for _, st := range stages {
				st.ch <- chunk{b: (*bufs[i])[:n], wg: wg}
			}
			pend[i] = wg
		}
		if err == io.EOF || err == io.ErrUnexpectedEOF {
			break
		}
		if err != nil {
			rerr = err
			break
		}
	}
	for _, p := range pend {
		if p != nil {
			p.Wait()
		}
	}
	closeAll()
	if rerr != nil {
		return total, sums{}, rerr
	}
	if err := writeErr(); err != nil {
		return total, sums{}, err
	}
	var s sums
	for i, h := range hs {
		v := hex.EncodeToString(h.Sum(nil))
		switch names[i] {
		case "sha1":
			s.SHA1 = v
		case "md5":
			s.MD5 = v
		}
	}
	return total, s, nil
}

// cloneOrCopy copies src to dst, using a reflink (instant on Btrfs) when the
// filesystem supports it and copy_file_range otherwise.
func cloneOrCopy(dst, src *os.File) error {
	if err := unix.IoctlFileClone(int(dst.Fd()), int(src.Fd())); err == nil {
		return nil
	}
	if _, err := src.Seek(0, io.SeekStart); err != nil {
		return err
	}
	if err := dst.Truncate(0); err != nil {
		return err
	}
	_, err := io.Copy(dst, src) // uses copy_file_range on Linux
	return err
}

// preallocate reserves space for a file of size n; failures are ignored
// because not every filesystem supports it.
func preallocate(f *os.File, n int64) {
	if n <= 1<<20 {
		return
	}
	// On copy-on-write Btrfs (Synology's default volume format) fallocate
	// cannot reserve space for later writes and splits the preallocated
	// extent on every write, so it only adds work.
	var st unix.Statfs_t
	if unix.Fstatfs(int(f.Fd()), &st) == nil && uint32(st.Type) == uint32(unix.BTRFS_SUPER_MAGIC) {
		return
	}
	_ = unix.Fallocate(int(f.Fd()), unix.FALLOC_FL_KEEP_SIZE, 0, n)
}
