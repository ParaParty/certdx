package server

import (
	"context"
	"errors"
	"fmt"
	"os"
	"sync"
	"time"

	"pkg.para.party/certdx/pkg/acme"
	"pkg.para.party/certdx/pkg/certverify"
	"pkg.para.party/certdx/pkg/config"
	"pkg.para.party/certdx/pkg/logging"
)

const (
	// Delay after a request got no response. DNS provider and S3 failures
	// come after the order exists at the CA, hence the 30m cap.
	networkRetryMin = 30 * time.Second
	networkRetryMax = 30 * time.Minute
	// Delay after a CA rejection or a challenge failure, which a quick retry
	// would only repeat while using up the CA's failed-validation limit.
	failureRetryMin = 10 * time.Minute
	failureRetryMax = time.Hour
)

// errRenewBackoff is returned by renew while an entry waits to order again.
var errRenewBackoff = errors.New("waiting to retry a failed order")

type CertT struct {
	FullChain   []byte    `json:"fullChain"`
	Key         []byte    `json:"key"`
	ValidBefore time.Time `json:"validBefore"`
	RenewAt     time.Time `json:"renewAt"`
}

type CertDXServer struct {
	Config config.ServerConfig

	acme      acme.Obtainer
	certCache certCache
	certStore *CertStore

	// orderPermits holds one token per ACME order in flight; see
	// obtainWithPermit. Sized from Config on first use.
	orderPermits     chan struct{}
	orderPermitsOnce sync.Once

	// rootCtx is the lifecycle parent for every server subgoroutine
	// (HttpSrv, SDSSrv, every per-entry renewer).
	// Stop cancels it exactly once via stopOnce. There is no separate
	// stop chan — context cancellation is the single signal.
	rootCtx    context.Context
	rootCancel context.CancelFunc
	stopOnce   sync.Once
}

func MakeCertDXServer() (*CertDXServer, error) {
	store, err := NewCertStore()
	if err != nil {
		return nil, err
	}
	rootCtx, rootCancel := context.WithCancel(context.Background())
	ret := &CertDXServer{
		certCache:  makeCertCache(),
		certStore:  store,
		rootCtx:    rootCtx,
		rootCancel: rootCancel,
	}
	ret.Config.SetDefault()

	return ret, nil
}

func (c *CertT) IsValid() bool {
	return time.Now().Before(c.ValidBefore)
}

func (s *CertDXServer) Init() error {
	var err error

	s.acme, err = acme.MakeACME(&s.Config)
	if err != nil {
		return fmt.Errorf("initialize ACME: %w", err)
	}

	if err = s.loadCertStore(); err != nil {
		// It's okay that previous saved cert can not be loaded, just log and continue to run
		logging.Warn("Load cache file failed: %s", err)
	}

	return nil
}

func (s *CertDXServer) loadCertStore() error {
	dropped, err := s.certStore.load()
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		} else {
			// The file is left as it is for inspection or rollback.
			return err
		}
	}
	if dropped > 0 {
		// Remove discarded entries (expired, or poisoned before names
		// were validated) from disk now rather than at the next renewal.
		// On failure the validated entries are still served from memory.
		if err := s.certStore.rewrite(); err != nil {
			logging.Warn("Rewriting cache file without %d discarded entries failed: %s", dropped, err)
		} else {
			logging.Info("Rewrote cache file without %d discarded entries", dropped)
		}
	}

	s.certCache.mutex.Lock()
	for _, cache := range s.certStore.entries {
		entry, err := s.certCache.getNoLock(cache.Domains)
		if err != nil {
			logging.Warn("Skipping cached cert for domains %v: %s", cache.Domains, err)
			continue
		}
		entry.stateMu.Lock()
		entry.cert = cache.Cert
		entry.stateMu.Unlock()
	}
	s.certCache.mutex.Unlock()

	logging.Info("Previous cache loaded")
	return nil
}

// renew obtains a fresh cert from ACME if the cached cert is past ValidBefore
// or missing, updates the cache, and broadcasts the new version to every
// subscriber waiting on WaitForUpdate.
//
// Each call places at most one order. After a failed order the entry does not
// order again until its retry delay passes, whichever path calls renew. ctx is
// only checked before ordering; the lego client is not context-aware.
func (s *CertDXServer) renew(ctx context.Context, c *certEntry) (bool, error) {
	if err := s.stopped(ctx); err != nil {
		return false, err
	}

	c.renewMu.Lock()
	defer c.renewMu.Unlock()
	// Waiting for renewMu cannot be cancelled; don't order for a caller
	// that went away, or a server that stopped, meanwhile.
	if err := s.stopped(ctx); err != nil {
		return false, err
	}

	logging.Info("Checking cert: %v", c.domains)
	// Re-check under renewMu: if a concurrent caller already refreshed the
	// cert while we were waiting on the mutex, observe the fresh cert and
	// skip the ACME round-trip. This collapses concurrent expired-cert
	// fetches into one ACME call.
	current, _ := c.Snapshot()
	if current.IsValid() {
		logging.Info("Cert: %v is valid until %s", c.domains, current.ValidBefore)
		return false, nil
	}

	if err := c.backoffErr(); err != nil {
		return false, err
	}

	newCert, err := s.obtainWithPermit(ctx, c.domains)
	if err != nil {
		// lego ignores ctx once ordering; only its pre-check returns ctx's error.
		if stopErr := s.stopped(ctx); stopErr != nil && errors.Is(err, stopErr) {
			return false, err
		}
		c.failures++
		kind, delay := retryDelay(err, c.failures)
		c.stateMu.Lock()
		c.retryAt, c.lastErr = time.Now().Add(delay), err
		c.stateMu.Unlock()
		return false, fmt.Errorf("%s, next order in %s: %w", kind, delay, err)
	}
	c.failures = 0

	// Broadcast: under stateMu, swap in the new cert + version and
	// close+replace the updated chan. Holding stateMu makes the
	// (cert, version) pair atomic for Snapshot readers and keeps
	// WaitForUpdate's chan snapshot consistent with the version it sees.
	c.stateMu.Lock()
	c.cert = newCert
	c.version++
	c.retryAt, c.lastErr = time.Time{}, nil
	close(c.updated)
	c.updated = make(chan struct{})
	c.stateMu.Unlock()

	// Persisted regardless of ctx: the cert is already issued and broadcast.
	if err := s.certStore.saveEntry(&certStoreEntry{Domains: c.domains, Cert: newCert}); err != nil {
		logging.Warn("Update domains cache to file failed: %s", err)
	}

	logging.Info("Obtained new cert: %v", c.domains)
	return true, nil
}

// permits returns the order permit semaphore, sized by
// ACME.maxConcurrentOrders the first time it is needed.
func (s *CertDXServer) permits() chan struct{} {
	s.orderPermitsOnce.Do(func() {
		n := s.Config.ACME.MaxConcurrentOrders
		if n <= 0 {
			n = config.DefaultMaxConcurrentOrders
		}
		s.orderPermits = make(chan struct{}, n)
	})
	return s.orderPermits
}

// obtainWithPermit is obtain once one of the ACME.maxConcurrentOrders order
// permits is free, so no number of new domain sets can start more orders
// than that at once (security audit V2). The permit covers only the order:
// it is held until lego returns, which it cannot be made to do early, and
// released before the caller persists the cert. Waiting for a permit ends
// with ctx or with Stop, returning its error.
func (s *CertDXServer) obtainWithPermit(ctx context.Context, domains []string) (CertT, error) {
	permits := s.permits()
	select {
	case permits <- struct{}{}:
	case <-ctx.Done():
		return CertT{}, ctx.Err()
	case <-s.rootCtx.Done():
		return CertT{}, s.rootCtx.Err()
	}
	defer func() { <-permits }()
	// select picks at random among ready cases: check again before ordering.
	if err := s.stopped(ctx); err != nil {
		return CertT{}, err
	}
	return s.obtain(ctx, domains)
}

// stopped is ctx's error, or the server's once Stop has been called. A
// ctx derived from rootCtx through context.AfterFunc learns of Stop only
// after a goroutine runs, so the root is checked directly before ordering.
func (s *CertDXServer) stopped(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return s.rootCtx.Err()
}

// obtain places one order for domains and returns the cert with its ValidBefore.
func (s *CertDXServer) obtain(ctx context.Context, domains []string) (CertT, error) {
	validBefore := targetValidBefore(time.Now(), s.Config.ACME.CertLifeTimeDuration)
	fullchain, key, err := s.acme.Obtain(ctx, domains, validBefore.Add(s.Config.ACME.RenewTimeLeftDuration))
	if err != nil {
		return CertT{}, err
	}
	// A cert that is not exactly what was ordered is a failed order: it is
	// neither cached nor handed out (security audit V3).
	if _, err := certverify.Issued(fullchain, key, domains); err != nil {
		return CertT{}, fmt.Errorf("issued cert %v: %w", domains, err)
	}

	notAfter, err := leafNotAfter(fullchain)
	if err != nil {
		return CertT{}, fmt.Errorf("issued cert %v: %w", domains, err)
	}
	// The CA may issue a shorter cert than certLifeTime + renewTimeLeft.
	if renewBy := notAfter.Add(-s.Config.ACME.RenewTimeLeftDuration); renewBy.Before(validBefore) {
		logging.Info("Issued cert %v expires at %s, renewing it from %s", domains, notAfter, renewBy)
		validBefore = renewBy
	}
	if !validBefore.After(time.Now()) {
		return CertT{}, fmt.Errorf("issued cert %v expires at %s, within renewTimeLeft", domains, notAfter)
	}

	return CertT{
		FullChain:   fullchain,
		Key:         key,
		ValidBefore: validBefore,
		RenewAt:     time.Now(),
	}, nil
}

// retryDelay is how long an entry waits to order again after its
// failures-th consecutive failed order.
func retryDelay(err error, failures int) (acme.Failure, time.Duration) {
	kind, after := acme.Classify(err)
	switch kind {
	case acme.FailureRateLimited:
		if after <= 0 {
			return kind, failureRetryMax
		}
		return kind, max(after, networkRetryMin)
	case acme.FailureNetwork:
		return kind, backoff(networkRetryMin, networkRetryMax, failures)
	default:
		return kind, backoff(failureRetryMin, failureRetryMax, failures)
	}
}

// backoff doubles lo for each failure after the first, up to hi.
func backoff(lo, hi time.Duration, failures int) time.Duration {
	d := lo
	for i := 1; i < failures && d < hi; i++ {
		d *= 2
	}
	return min(d, hi)
}

func (s *CertDXServer) subscribeCertCacheEntry(ctx context.Context, c *certEntry) {
	logging.Info("Start subscribing cert: %v", c.domains)
	defer logging.Info("Stopped subscribing cert: %v", c.domains)

	for {
		if _, err := s.renew(ctx, c); err != nil {
			if ctx.Err() != nil {
				return
			}
			logging.Error("Failed to renew cert %v: %s", c.domains, err)
		}

		cert := c.Cert()
		// Wake at ValidBefore so the renewal starts on time.
		wait := min(s.Config.ACME.RenewTimeLeftDuration/4, time.Until(cert.ValidBefore))
		if !cert.IsValid() {
			wait = time.Until(c.nextOrder())
		}

		t := time.NewTimer(wait)
		select {
		case <-t.C:
			// Do next check
		case <-ctx.Done():
			t.Stop()
			return
		}
	}
}

// Subscribe registers a consumer for the entry's renewal stream. The first
// subscriber kicks off a per-entry renewal goroutine whose context is
// derived from rootCtx (so server Stop drains it cleanly); further
// subscribers just bump the refcount.
func (s *CertDXServer) subscribe(c *certEntry) {
	var (
		ctx    context.Context
		cancel context.CancelFunc
		start  bool
	)

	c.stateMu.Lock()
	if c.subscribing == 0 {
		ctx, cancel = context.WithCancel(s.rootCtx)
		c.cancelRenew = cancel
		start = true
	}
	c.subscribing++
	c.stateMu.Unlock()

	if start {
		go s.subscribeCertCacheEntry(ctx, c)
	}
}

// Release drops a consumer. When the last consumer leaves, the renewal
// goroutine's context is cancelled and it winds down.
func (s *CertDXServer) release(c *certEntry) {
	var cancel context.CancelFunc

	c.stateMu.Lock()
	if c.subscribing > 0 {
		c.subscribing--
	}
	if c.subscribing == 0 {
		cancel = c.cancelRenew
		c.cancelRenew = nil
		c.stateMu.Unlock()
	} else {
		c.stateMu.Unlock()
	}

	if cancel != nil {
		cancel()
	}
}

func (s *CertDXServer) isSubscribing(c *certEntry) bool {
	c.stateMu.Lock()
	defer c.stateMu.Unlock()
	return c.subscribing != 0
}

// Stop signals every server goroutine to wind down. It is safe to call
// concurrently and from any number of callers; only the first call cancels
// the root context.
func (s *CertDXServer) Stop() {
	s.stopOnce.Do(s.rootCancel)
}

// Wait blocks until Stop is called (by signal handler, by a failing
// subserver, or by any other caller). main uses it as the single
// blocking point so a subserver crash doesn't leave the process alive
// with no listener.
func (s *CertDXServer) Wait() {
	<-s.rootCtx.Done()
}
