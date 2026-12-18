package store

import (
	"fmt"
	"sync"
	"testing"
)

// Regression: flushLocked used to iterate s.pending outside s.mu while
// PutChecksum kept writing to it ("fatal error: concurrent map iteration and
// map write" under parallel uploads).
func TestPutChecksumFlushConcurrent(t *testing.T) {
	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	var wg sync.WaitGroup
	for w := 0; w < 8; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			for i := 0; i < 2000; i++ {
				s.PutChecksum("s", fmt.Sprintf("w%d/f%d", w, i), Checksum{Size: int64(i), MtimeNs: 1, SHA1: "h"})
				if i%100 == 0 {
					s.Flush()
				}
			}
		}(w)
	}
	wg.Wait()
	if err := s.Flush(); err != nil {
		t.Fatal(err)
	}
	if c, _ := s.GetChecksum("s", "w3/f1999", 1999, 1); c == nil || c.SHA1 != "h" {
		t.Error("checksum lost")
	}
}
