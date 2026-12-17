// Package ratelimit implements per-user bandwidth limits shared across connections.
package ratelimit

import (
	"context"
	"io"
	"net/http"
	"sync"

	"golang.org/x/time/rate"
)

// Registry hands out one limiter per key and direction.
type Registry struct {
	mu sync.Mutex
	m  map[string]*rate.Limiter
}

// NewRegistry returns an empty registry.
func NewRegistry() *Registry { return &Registry{m: map[string]*rate.Limiter{}} }

// Get returns the limiter for key at bytesPerSec, or nil when unlimited.
// A changed rate for an existing key updates the limiter in place.
func (r *Registry) Get(key string, bytesPerSec int64) *rate.Limiter {
	if bytesPerSec <= 0 {
		return nil
	}
	burst := int(min(max(bytesPerSec/4, 64<<10), 4<<20))
	r.mu.Lock()
	defer r.mu.Unlock()
	l := r.m[key]
	if l == nil {
		l = rate.NewLimiter(rate.Limit(bytesPerSec), burst)
		r.m[key] = l
	} else if l.Limit() != rate.Limit(bytesPerSec) {
		l.SetLimit(rate.Limit(bytesPerSec))
		l.SetBurst(burst)
	}
	return l
}

// Reader limits reads from R.
type Reader struct {
	R   io.Reader
	L   *rate.Limiter
	Ctx context.Context
}

func (r *Reader) Read(p []byte) (int, error) {
	if b := r.L.Burst(); len(p) > b {
		p = p[:b]
	}
	n, err := r.R.Read(p)
	if n > 0 {
		if werr := r.L.WaitN(r.Ctx, n); werr != nil && err == nil {
			err = werr
		}
	}
	return n, err
}

// ResponseWriter limits the body written to an http.ResponseWriter.
type ResponseWriter struct {
	http.ResponseWriter
	L   *rate.Limiter
	Ctx context.Context
}

func (w *ResponseWriter) Write(p []byte) (int, error) {
	written := 0
	b := w.L.Burst()
	for len(p) > 0 {
		chunk := p
		if len(chunk) > b {
			chunk = chunk[:b]
		}
		if err := w.L.WaitN(w.Ctx, len(chunk)); err != nil {
			return written, err
		}
		n, err := w.ResponseWriter.Write(chunk)
		written += n
		if err != nil {
			return written, err
		}
		p = p[len(chunk):]
	}
	return written, nil
}

// Unwrap lets http.ResponseController reach the underlying writer.
func (w *ResponseWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }
