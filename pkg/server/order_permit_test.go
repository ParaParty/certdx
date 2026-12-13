package server

import (
	"context"
	"errors"
	"fmt"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"pkg.para.party/certdx/pkg/acme"
)

// gatedObtainer holds every order until release is closed (or the order's
// own gate, if one is set), counting orders and the peak in flight.
type gatedObtainer struct {
	mock     *acme.MockACME
	release  chan struct{}
	err     error

	orders   atomic.Int64
	inFlight atomic.Int64
	peak     atomic.Int64
	started  chan []string
}

func newGatedObtainer() *gatedObtainer {
	return &gatedObtainer{
		mock:    acme.NewMockACME(48 * time.Hour),
		release: make(chan struct{}),
		started: make(chan []string, 64),
	}
}

func (g *gatedObtainer) Obtain(ctx context.Context, domains []string, deadline time.Time) ([]byte, []byte, error) {
	g.orders.Add(1)
	n := g.inFlight.Add(1)
	defer g.inFlight.Add(-1)
	for {
		p := g.peak.Load()
		if n <= p || g.peak.CompareAndSwap(p, n) {
			break
		}
	}
	g.started <- domains
	// Like lego, an order that has started ignores ctx.
	<-g.release
	if g.err != nil {
		return nil, nil, g.err
	}
	return g.mock.Obtain(context.Background(), domains, deadline)
}

func makePermitTestServer(t *testing.T, limit int, obtainer acme.Obtainer) *CertDXServer {
	t.Helper()
	s := makeTestServer("", "/", []string{"example.com"})
	s.certStore = makeTempCertStore(t)
	s.Config.ACME.CertLifeTimeDuration = 24 * time.Hour
	s.Config.ACME.RenewTimeLeftDuration = time.Hour
	s.Config.ACME.MaxConcurrentOrders = limit
	s.acme = obtainer
	t.Cleanup(s.Stop)
	return s
}

func waitStarted(t *testing.T, g *gatedObtainer, n int) {
	t.Helper()
	for i := 0; i < n; i++ {
		select {
		case <-g.started:
		case <-time.After(5 * time.Second):
			t.Fatalf("only %d of %d orders started", i, n)
		}
	}
}

func assertPermitsFree(t *testing.T, s *CertDXServer) {
	t.Helper()
	if held := len(s.permits()); held != 0 {
		t.Fatalf("%d order permits still held, want 0", held)
	}
}

func assertNoBackoff(t *testing.T, e *certEntry) {
	t.Helper()
	e.renewMu.Lock()
	failures := e.failures
	e.renewMu.Unlock()
	e.stateMu.Lock()
	retryAt, lastErr := e.retryAt, e.lastErr
	e.stateMu.Unlock()
	if failures != 0 || !retryAt.IsZero() || lastErr != nil {
		t.Fatalf("cancelled renew left backoff: failures=%d retryAt=%s lastErr=%v", failures, retryAt, lastErr)
	}
}

func TestOrderPermitsCapConcurrentOrders(t *testing.T) {
	const limit, sets = 2, 6
	g := newGatedObtainer()
	s := makePermitTestServer(t, limit, g)

	var wg sync.WaitGroup
	errs := make(chan error, sets)
	for i := 0; i < sets; i++ {
		e := newCertEntry([]string{fmt.Sprintf("s%d.example.com", i)})
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := s.renew(context.Background(), e); err != nil {
				errs <- err
			}
		}()
	}
	waitStarted(t, g, limit)
	// Give the queued renews time to (wrongly) start an order.
	time.Sleep(100 * time.Millisecond)
	if got := g.orders.Load(); got != limit {
		t.Fatalf("%d orders started with %d permits", got, limit)
	}
	close(g.release)
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Errorf("renew: %v", err)
	}
	if got := g.orders.Load(); got != sets {
		t.Fatalf("orders = %d, want %d", got, sets)
	}
	if got := g.peak.Load(); got != limit {
		t.Fatalf("peak concurrent orders = %d, want %d", got, limit)
	}
	assertPermitsFree(t, s)
}

func TestOrderPermitReturnedOnObtainError(t *testing.T) {
	g := newGatedObtainer()
	g.err = errors.New("ca says no")
	close(g.release)
	s := makePermitTestServer(t, 1, g)

	e := newCertEntry([]string{"a.example.com"})
	if _, err := s.renew(context.Background(), e); err == nil {
		t.Fatal("renew succeeded, want the order error")
	}
	assertPermitsFree(t, s)
}

func TestHTTPRenewStopsWaitingWhenClientLeaves(t *testing.T) {
	g := newGatedObtainer()
	s := makePermitTestServer(t, 1, g)

	holder := newCertEntry([]string{"a.example.com"})
	holderDone := make(chan error, 1)
	go func() {
		_, err := s.renew(context.Background(), holder)
		holderDone <- err
	}()
	waitStarted(t, g, 1)

	ctx, cancel := context.WithCancel(context.Background())
	r := httptest.NewRequest("POST", "/", nil).WithContext(ctx)
	waiter := newCertEntry([]string{"b.example.com"})
	done := make(chan error, 1)
	go func() {
		_, err := s.renewForRequest(r, waiter)
		done <- err
	}()
	time.Sleep(50 * time.Millisecond)
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("renew err = %v, want context.Canceled", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("HTTP renew waiting for a permit did not return when the client left")
	}

	close(g.release)
	if err := <-holderDone; err != nil {
		t.Fatalf("holder renew: %v", err)
	}
	assertPermitsFree(t, s)
}
