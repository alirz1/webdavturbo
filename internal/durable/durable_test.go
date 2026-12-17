package durable

import (
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func TestBatch(t *testing.T) {
	s := New(20 * time.Millisecond)
	dir := t.TempDir()
	var wg sync.WaitGroup
	start := time.Now()
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			f, err := os.Create(filepath.Join(dir, string(rune('a'+i))))
			if err != nil {
				t.Error(err)
				return
			}
			defer f.Close()
			f.WriteString("x")
			for _, m := range []string{"batch", "strict", "none"} {
				if err := s.Sync(f, m); err != nil {
					t.Error(m, err)
				}
			}
		}(i)
	}
	wg.Wait()
	if time.Since(start) > 5*time.Second {
		t.Fatal("batch sync too slow")
	}
}

func TestBatchFlushes(t *testing.T) {
	s := New(10 * time.Millisecond)
	done := make(chan error, 10)
	s.Flushed = func(err error) { done <- err }
	f, err := os.Create(filepath.Join(t.TempDir(), "f"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	start := time.Now()
	for i := 0; i < 5; i++ {
		if err := s.Sync(f, "batch"); err != nil {
			t.Fatal(err)
		}
	}
	if time.Since(start) > 5*time.Millisecond {
		t.Fatal("batch Sync blocked")
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("no flush")
	}
	select {
	case <-done:
		t.Fatal("more than one flush for one batch")
	case <-time.After(50 * time.Millisecond):
	}
}
