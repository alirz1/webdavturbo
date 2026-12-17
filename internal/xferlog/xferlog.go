// Package xferlog writes a transfer log of file operations, one JSON object per line.
package xferlog

import (
	"bufio"
	"encoding/json"
	"os"
	"sync"
	"time"
)

// Entry is one logged operation.
type Entry struct {
	Time     time.Time `json:"time"`
	User     string    `json:"user"`
	IP       string    `json:"ip"`
	Method   string    `json:"method"`
	Path     string    `json:"path"`
	Dest     string    `json:"dest,omitempty"`
	Status   int       `json:"status"`
	Bytes    int64     `json:"bytes"`
	Duration float64   `json:"duration_ms"`
}

// Logger appends entries to a file. A nil *Logger discards entries.
type Logger struct {
	mu   sync.Mutex
	f    *os.File
	w    *bufio.Writer
	t    *time.Ticker
	done chan struct{}
}

// Open opens path for appending; flushes buffered lines every second.
func Open(path string) (*Logger, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o640)
	if err != nil {
		return nil, err
	}
	l := &Logger{f: f, w: bufio.NewWriterSize(f, 64<<10), t: time.NewTicker(time.Second), done: make(chan struct{})}
	go func() {
		for {
			select {
			case <-l.t.C:
				l.mu.Lock()
				l.w.Flush()
				l.mu.Unlock()
			case <-l.done:
				return
			}
		}
	}()
	return l, nil
}

// Log records e.
func (l *Logger) Log(e Entry) {
	if l == nil {
		return
	}
	b, err := json.Marshal(e)
	if err != nil {
		return
	}
	l.mu.Lock()
	l.w.Write(b)
	l.w.WriteByte('\n')
	l.mu.Unlock()
}

// Close flushes and closes the log.
func (l *Logger) Close() error {
	if l == nil {
		return nil
	}
	l.t.Stop()
	close(l.done)
	l.mu.Lock()
	defer l.mu.Unlock()
	l.w.Flush()
	return l.f.Close()
}
