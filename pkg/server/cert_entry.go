package server

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"pkg.para.party/certdx/pkg/config"
	"pkg.para.party/certdx/pkg/domain"
)

// ErrNoDomains is returned when a cert is requested for an empty domain set.
var ErrNoDomains = errors.New("no domains requested")

// errPackBudget refuses a client a new cert pack: the server holds
// ACME.maxCertPacks packs, or clients added ACME.newPacksPerHour lately.
var errPackBudget = errors.New("cert pack budget exceeded")

// certEntry holds one domain bundle's cached cert, the "renewed" broadcast
// channel, and the renewal-goroutine lifecycle.
//
// Concurrency:
//
//   - renewMu serializes concurrent Renew calls; held for the duration of the
//     ACME obtain so a single in-flight call wins per renewal.
//   - stateMu protects everything that is not the ACME call: the cert/version
//     pair, the `updated` chan swap, and the cancelRenew handle that
//     subscribe / release shuffle. It is held only briefly, so readers
//     (Snapshot, WaitForUpdate) never block waiting on an ACME call to finish.
//   - subscribing is the consumer refcount, guarded by stateMu. subscribe
//     transitions 0->1 spawn the renewal goroutine; release transitions 1->0
//     cancel it via cancelRenew.
type certEntry struct {
	domains []string // canonical, see domain.Canonical

	renewMu  sync.Mutex // serializes Renew (held during ACME)
	failures int        // consecutive failed orders, guarded by renewMu

	stateMu     sync.Mutex // brief; guards everything below
	cert        CertT
	version     uint64
	updated     chan struct{} // closed on each successful renewal, then replaced
	cancelRenew context.CancelFunc

	subscribing int64

	// When renew may order again after a failure, and that failure. Kept
	// under stateMu so HTTP requests can read them during an order.
	retryAt time.Time
	lastErr error
}

// cacheKey identifies a canonical domain set inside the server. Each name
// is written as "<length>:<name>", so distinct lists always encode to
// distinct keys whatever bytes the names hold. domain.Key is not used: it
// hashes names joined by NUL, which a name containing NUL can collide with
// (security audit V1), and it is public API the client keeps using.
type cacheKey string

// makeCacheKey encodes domains as given; pass domain.Canonical output.
func makeCacheKey(domains []string) cacheKey {
	var b strings.Builder
	for _, d := range domains {
		b.WriteString(strconv.Itoa(len(d)))
		b.WriteByte(':')
		b.WriteString(d)
	}
	return cacheKey(b.String())
}

type certCache struct {
	entries map[cacheKey]*certEntry
	mutex   sync.Mutex

	// Token bucket for packs added by clients, guarded by mutex. Filled
	// on first use; see admit.
	newPackTokens float64
	tokensAt      time.Time
	now           func() time.Time // time.Now; tests replace it
}

func makeCertCache() certCache {
	return certCache{
		entries: make(map[cacheKey]*certEntry),
	}
}

func newCertEntry(domains []string) *certEntry {
	return &certEntry{
		domains: domains,
		updated: make(chan struct{}),
	}
}

// getNoLock returns the entry for domains, creating it if absent. The caller
// must hold c.mutex.
func (c *certCache) getNoLock(domains []string) (*certEntry, error) {
	domains = domain.Canonical(domains)
	if len(domains) == 0 {
		return nil, ErrNoDomains
	}

	entryKey := makeCacheKey(domains)
	entry, ok := c.entries[entryKey]
	if ok {
		// Cannot happen with an injective key; guards against a future
		// key change handing one set's certificate to another.
		if !slices.Equal(entry.domains, domains) {
			return nil, fmt.Errorf("cache entry for %q holds domains %q", domains, entry.domains)
		}
		return entry, nil
	}

	entry = newCertEntry(domains)
	c.entries[entryKey] = entry
	return entry, nil
}

// get returns the entry for domains, creating it if absent, outside the
// client budget. Only for the server's own sets (HttpServer.names).
func (c *certCache) get(domains []string) (*certEntry, error) {
	c.mutex.Lock()
	defer c.mutex.Unlock()
	return c.getNoLock(domains)
}

// admit returns the entries for the domain sets a client asked for,
// creating the missing ones only if all of them fit the budget: the cache
// may hold at most maxPacks entries, and clients may add perHour entries
// an hour (security audit V2). Otherwise it creates nothing and returns
// errPackBudget. Sets already cached cost nothing, so renewals and
// repeat requests always pass. Budget and insert share one critical
// section, so concurrent requests cannot overspend it.
func (c *certCache) admit(sets [][]string, maxPacks, perHour int) ([]*certEntry, error) {
	canonical := make([][]string, len(sets))
	newKeys := make(map[cacheKey]bool)
	c.mutex.Lock()
	defer c.mutex.Unlock()
	for i, domains := range sets {
		canonical[i] = domain.Canonical(domains)
		if len(canonical[i]) == 0 {
			return nil, ErrNoDomains
		}
		if k := makeCacheKey(canonical[i]); c.entries[k] == nil {
			newKeys[k] = true
		}
	}

	if n := len(newKeys); n > 0 {
		if total := len(c.entries) + n; total > maxPacks {
			return nil, fmt.Errorf("%w: would hold %d cert packs, at most %d allowed", errPackBudget, total, maxPacks)
		}
		c.refillNoLock(perHour)
		if float64(n) > c.newPackTokens {
			return nil, fmt.Errorf("%w: at most %d new cert packs an hour", errPackBudget, perHour)
		}
		c.newPackTokens -= float64(n)
	}

	entries := make([]*certEntry, len(canonical))
	for i, domains := range canonical {
		entry, err := c.getNoLock(domains)
		if err != nil {
			return nil, err
		}
		entries[i] = entry
	}
	return entries, nil
}

// refillNoLock tops the bucket up for the time since the last call; it
// starts full. The caller must hold c.mutex.
func (c *certCache) refillNoLock(perHour int) {
	now := time.Now()
	if c.now != nil {
		now = c.now()
	}
	if c.tokensAt.IsZero() {
		c.newPackTokens = float64(perHour)
	} else if elapsed := now.Sub(c.tokensAt); elapsed > 0 {
		c.newPackTokens = min(float64(perHour), c.newPackTokens+elapsed.Hours()*float64(perHour))
	}
	c.tokensAt = now
}

// admitOne is admit for a single domain set.
func (s *CertDXServer) admitOne(domains []string) (*certEntry, error) {
	entries, err := s.admit([][]string{domains})
	if err != nil {
		return nil, err
	}
	return entries[0], nil
}

// admit is certCache.admit with the configured limits.
func (s *CertDXServer) admit(sets [][]string) ([]*certEntry, error) {
	maxPacks, perHour := s.Config.ACME.MaxCertPacks, s.Config.ACME.NewPacksPerHour
	if maxPacks <= 0 {
		maxPacks = config.DefaultMaxCertPacks
	}
	if perHour <= 0 {
		perHour = config.DefaultNewPacksPerHour
	}
	return s.certCache.admit(sets, maxPacks, perHour)
}

// nextOrder is when renew may order again after a failure.
func (c *certEntry) nextOrder() time.Time {
	c.stateMu.Lock()
	defer c.stateMu.Unlock()
	return c.retryAt
}

// backoffErr wraps errRenewBackoff with the last failure while the entry
// waits to order again, and is nil otherwise.
func (c *certEntry) backoffErr() error {
	c.stateMu.Lock()
	defer c.stateMu.Unlock()
	if !time.Now().Before(c.retryAt) {
		return nil
	}
	return fmt.Errorf("%w until %s: %w", errRenewBackoff, c.retryAt.Format(time.RFC3339), c.lastErr)
}

// Snapshot returns the current cert and the version that minted it. The pair
// is read atomically under stateMu so callers get a consistent view: any
// subsequent renewal observed via WaitForUpdate is guaranteed to be a strictly
// newer version than the one returned here.
func (c *certEntry) Snapshot() (CertT, uint64) {
	c.stateMu.Lock()
	defer c.stateMu.Unlock()
	return c.cert, c.version
}

// Cert returns the current cached cert.
func (c *certEntry) Cert() CertT {
	cert, _ := c.Snapshot()
	return cert
}

// WaitForUpdate blocks until the entry's version moves past seen, or until ctx
// is done. Returns the current version after waking. Callers should check
// ctx.Err() to distinguish "new version" from "ctx fired".
//
// stateMu is held only briefly to snapshot the current `updated` chan; the long
// blocking select happens with the mutex released. The renewer's update of
// cert/version and the chan swap happen together under stateMu, so a wait that
// observed an old version is guaranteed to be sleeping on the same chan the
// renewer will close.
func (c *certEntry) WaitForUpdate(ctx context.Context, seen uint64) uint64 {
	c.stateMu.Lock()
	if c.version != seen {
		v := c.version
		c.stateMu.Unlock()
		return v
	}
	ch := c.updated
	c.stateMu.Unlock()

	select {
	case <-ch:
	case <-ctx.Done():
	}

	c.stateMu.Lock()
	v := c.version
	c.stateMu.Unlock()
	return v
}
