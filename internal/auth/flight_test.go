package auth

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/alirz1/webdavturbo/internal/config"
)

// slowDSM is a Verifier that takes a while, like a DSM login on a busy NAS.
type slowDSM struct {
	delay  time.Duration
	gate   chan struct{} // when set, each call waits for a receive-able value
	calls  atomic.Int32
	reject atomic.Bool
}

func (s *slowDSM) Verify(ctx context.Context, user, pass string) error {
	s.calls.Add(1)
	if s.gate != nil {
		select {
		case <-s.gate:
		case <-ctx.Done():
			return ErrUnavailable
		}
	}
	select {
	case <-time.After(s.delay):
	case <-ctx.Done():
		return ErrUnavailable
	}
	if s.reject.Load() {
		return &DSMError{Code: 400}
	}
	return nil
}

func newTestAuth(v Verifier) *Authenticator {
	c := &config.Config{}
	c.Auth.CacheTTL = config.Duration(10 * time.Minute)
	c.Auth.StaleTTL = config.Duration(12 * time.Hour)
	c.Auth.MaxFailures = 10
	c.Auth.LockoutDuration = config.Duration(time.Minute)
	a := New(c, nil)
	a.SetDSMVerifier(v)
	return a
}

// A folder tap often sends several requests at once; they must share one login.
func TestConcurrentRequestsShareOneLogin(t *testing.T) {
	v := &slowDSM{delay: 200 * time.Millisecond}
	a := newTestAuth(v)
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := a.Authenticate(context.Background(), "ali", "pw", "10.0.0.2"); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	if n := v.calls.Load(); n != 1 {
		t.Fatalf("%d DSM logins for one credential, want 1", n)
	}
}

// The reported bug: the first tap waits on a DSM login and the client gives up;
// the second tap must reuse that login, not start over.
func TestRetryJoinsLoginOfCancelledRequest(t *testing.T) {
	v := &slowDSM{delay: 300 * time.Millisecond}
	a := newTestAuth(v)
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if _, err := a.Authenticate(ctx, "ali", "pw", "10.0.0.2"); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("cancelled request: %v", err)
	}
	start := time.Now()
	if _, err := a.Authenticate(context.Background(), "ali", "pw", "10.0.0.2"); err != nil {
		t.Fatalf("retry: %v", err)
	}
	if d := time.Since(start); d > 290*time.Millisecond {
		t.Fatalf("retry waited %v: it started a new login", d)
	}
	if n := v.calls.Load(); n != 1 {
		t.Fatalf("%d DSM logins, want 1", n)
	}
	// A cancelled request is not a failed login.
	a.mu.Lock()
	nf := len(a.failures)
	a.mu.Unlock()
	if nf != 0 {
		t.Fatalf("cancelled request counted as a failure")
	}
}

// After cache_ttl the first request must not wait for DSM; a changed password
// is still noticed by the background re-check.
func TestStaleCredentialServedWhileRechecked(t *testing.T) {
	v := &slowDSM{}
	a := newTestAuth(v)
	now := time.Now()
	a.now = func() time.Time { return now }
	if _, err := a.Authenticate(context.Background(), "ali", "pw", "10.0.0.2"); err != nil {
		t.Fatal(err)
	}

	// Idle past the TTL; DSM now hangs until released.
	now = now.Add(11 * time.Minute)
	v.gate = make(chan struct{})
	done := make(chan error, 1)
	go func() {
		_, err := a.Authenticate(context.Background(), "ali", "pw", "10.0.0.2")
		done <- err
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("request after idle waited for the DSM login")
	}
	v.gate <- struct{}{} // let the background check finish
	waitIdle(t, a)
	if n := v.calls.Load(); n != 2 {
		t.Fatalf("DSM calls %d, want 2", n)
	}
	// Refreshed: fresh again without another call.
	a.Authenticate(context.Background(), "ali", "pw", "10.0.0.2")
	if n := v.calls.Load(); n != 2 {
		t.Fatalf("refreshed entry not used (%d calls)", n)
	}

	// Password changed in DSM: the next stale use triggers a re-check that drops it.
	v.gate = nil
	v.reject.Store(true)
	now = now.Add(11 * time.Minute)
	a.Authenticate(context.Background(), "ali", "pw", "10.0.0.2")
	waitIdle(t, a)
	if _, err := a.Authenticate(context.Background(), "ali", "pw", "10.0.0.2"); !errors.Is(err, ErrInvalid) {
		t.Fatalf("old password still accepted: %v", err)
	}

	// Past stale_ttl the request waits for a real check.
	v.reject.Store(false)
	if _, err := a.Authenticate(context.Background(), "ali", "pw", "10.0.0.2"); err != nil {
		t.Fatal(err)
	}
	now = now.Add(13 * time.Hour)
	v.gate = make(chan struct{})
	done = make(chan error, 1)
	go func() {
		_, err := a.Authenticate(context.Background(), "ali", "pw", "10.0.0.2")
		done <- err
	}()
	select {
	case <-done:
		t.Fatal("credential older than stale_ttl accepted without a check")
	case <-time.After(100 * time.Millisecond):
	}
	v.gate <- struct{}{}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func waitIdle(t *testing.T, a *Authenticator) {
	t.Helper()
	for i := 0; i < 200; i++ {
		a.mu.Lock()
		n := len(a.inflight)
		a.mu.Unlock()
		if n == 0 {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("background check did not finish")
}
