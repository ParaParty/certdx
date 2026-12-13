package server

import (
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	discoveryv3 "github.com/envoyproxy/go-control-plane/envoy/service/discovery/v3"
	"google.golang.org/grpc/codes"

	"pkg.para.party/certdx/pkg/acme"
)

func set(i int) []string { return []string{fmt.Sprintf("s%d.example.com", i)} }

// fakeClock drives certCache.now.
type fakeClock struct{ t time.Time }

func (c *fakeClock) now() time.Time          { return c.t }
func (c *fakeClock) advance(d time.Duration) { c.t = c.t.Add(d) }
func newBudgetCache() (*certCache, *fakeClock) {
	clock := &fakeClock{t: time.Unix(1_800_000_000, 0)}
	c := makeCertCache()
	c.now = clock.now
	return &c, clock
}

func mustAdmit(t *testing.T, c *certCache, maxPacks, perHour int, sets ...[]string) {
	t.Helper()
	if _, err := c.admit(sets, maxPacks, perHour); err != nil {
		t.Fatalf("admit %v: %v", sets, err)
	}
}

func mustRefuse(t *testing.T, c *certCache, maxPacks, perHour int, sets ...[]string) {
	t.Helper()
	before := len(c.entries)
	if _, err := c.admit(sets, maxPacks, perHour); !errors.Is(err, errPackBudget) {
		t.Fatalf("admit %v: err = %v, want errPackBudget", sets, err)
	}
	if after := len(c.entries); after != before {
		t.Fatalf("refused admit changed the cache from %d to %d entries", before, after)
	}
}

func TestAdmitCapsTotalPacks(t *testing.T) {
	c, _ := newBudgetCache()
	for i := 0; i < 3; i++ {
		mustAdmit(t, c, 3, 100, set(i))
	}
	mustRefuse(t, c, 3, 100, set(3))
	// Cached sets, in any name order, still pass.
	mustAdmit(t, c, 3, 100, set(0))
	mustAdmit(t, c, 3, 100, []string{"S2.example.com."})
}

func TestAdmitRateLimitsNewPacks(t *testing.T) {
	c, clock := newBudgetCache()
	mustAdmit(t, c, 100, 2, set(0))
	mustAdmit(t, c, 100, 2, set(1))
	mustRefuse(t, c, 100, 2, set(2))
	mustAdmit(t, c, 100, 2, set(1)) // repeat requests cost nothing

	clock.advance(30 * time.Minute) // one token back
	mustAdmit(t, c, 100, 2, set(2))
	mustRefuse(t, c, 100, 2, set(3))

	clock.advance(10 * time.Hour) // refills to the bucket size, not past it
	mustAdmit(t, c, 100, 2, set(3), set(4))
	mustRefuse(t, c, 100, 2, set(5))
}

func TestAdmitIsAllOrNothing(t *testing.T) {
	c, _ := newBudgetCache()
	mustAdmit(t, c, 100, 3, set(0))
	// Two tokens left: three new sets are refused whole...
	mustRefuse(t, c, 100, 3, set(0), set(1), set(2), set(3))
	// ...a set named twice costs one token, a cached set none.
	mustAdmit(t, c, 100, 3, set(0), set(1), set(1), []string{"s2.example.com", "S2.EXAMPLE.COM"})
	if n := len(c.entries); n != 3 {
		t.Fatalf("cache holds %d entries, want 3", n)
	}

	// The total cap is also checked for the whole batch.
	mustRefuse(t, c, 4, 100, set(3), set(4))
}

func TestAdmitRejectsEmptySet(t *testing.T) {
	c, _ := newBudgetCache()
	if _, err := c.admit([][]string{set(0), {}}, 10, 10); !errors.Is(err, ErrNoDomains) {
		t.Fatalf("err = %v, want ErrNoDomains", err)
	}
	if len(c.entries) != 0 {
		t.Fatal("refused admit created entries")
	}
}

func TestAdmitDoesNotOverspendUnderConcurrency(t *testing.T) {
	for _, tc := range []struct{ maxPacks, perHour int }{{10, 1000}, {1000, 10}} {
		c, _ := newBudgetCache()
		var wg sync.WaitGroup
		var mu sync.Mutex
		admitted := 0
		for i := 0; i < 64; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				if _, err := c.admit([][]string{set(i)}, tc.maxPacks, tc.perHour); err == nil {
					mu.Lock()
					admitted++
					mu.Unlock()
				} else if !errors.Is(err, errPackBudget) {
					t.Error(err)
				}
			}()
		}
		wg.Wait()
		if admitted != 10 || len(c.entries) != 10 {
			t.Fatalf("%+v: admitted %d, cache holds %d, want 10", tc, admitted, len(c.entries))
		}
	}
}

// The server's own names and cache.json are never refused, though they
// fill the cache that clients' packs are counted against.
func TestPackBudgetExemptions(t *testing.T) {
	s := makeTestServer("", "/", []string{"example.com"})
	s.Config.ACME.MaxCertPacks = 2
	s.Config.ACME.NewPacksPerHour = 1

	// Write a cache.json holding three valid entries.
	m := acme.NewMockACME(48 * time.Hour)
	seed := &CertStore{path: filepath.Join(t.TempDir(), "cache.json"), entries: make(map[cacheKey]*certStoreEntry)}
	for i := 0; i < 3; i++ {
		chain, key, err := m.Obtain(t.Context(), set(i), time.Time{})
		if err != nil {
			t.Fatal(err)
		}
		if err := seed.saveEntry(&certStoreEntry{Domains: set(i), Cert: CertT{FullChain: chain, Key: key, ValidBefore: time.Now().Add(time.Hour)}}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := os.Stat(seed.path); err != nil {
		t.Fatal(err)
	}
	s.certStore = &CertStore{path: seed.path, entries: make(map[cacheKey]*certStoreEntry)}
	if err := s.loadCertStore(); err != nil {
		t.Fatal(err)
	}
	if n := len(cacheEntries(s)); n != 3 {
		t.Fatalf("loaded %d entries, want 3 despite maxCertPacks = 2", n)
	}

	// The server's own cert set.
	if _, err := s.certCache.get([]string{"certdx.example.com"}); err != nil {
		t.Fatalf("server names refused: %v", err)
	}
	// Clients: loaded sets pass, new ones do not.
	if _, err := s.admitOne(set(1)); err != nil {
		t.Fatalf("cached set refused: %v", err)
	}
	if _, err := s.admitOne(set(9)); !errors.Is(err, errPackBudget) {
		t.Fatalf("new set over the cap: err = %v, want errPackBudget", err)
	}
}

func TestHTTPRefusesNewPackOverBudget(t *testing.T) {
	s := makeTestServer("", "/", []string{"example.com"})
	s.certStore = makeTempCertStore(t)
	s.acme = acme.NewMockACME(48 * time.Hour)
	s.Config.ACME.MaxCertPacks = 1
	t.Cleanup(s.Stop)

	if w := postDomains(t, s, set(0)); w.Code != http.StatusOK {
		t.Fatalf("first set: status %d", w.Code)
	}
	if w := postDomains(t, s, set(1)); w.Code != http.StatusTooManyRequests {
		t.Fatalf("set over the cap: status %d, want 429", w.Code)
	}
	if w := postDomains(t, s, set(0)); w.Code != http.StatusOK {
		t.Fatalf("cached set after a refusal: status %d", w.Code)
	}
	if n := len(cacheEntries(s)); n != 1 {
		t.Fatalf("cache holds %d entries, want 1", n)
	}
}

func TestStreamSecretsRefusesPacksOverBudget(t *testing.T) {
	s := newSDSTestServer(t)
	s.Config.ACME.NewPacksPerHour = 3
	first, done := startStream(t, s)
	req := subscribeRequest(t, packsRequest(t, 2, 0))
	first.recv <- req
	expectNoOffer(t, first, done)

	// One token left; this stream asks for two new packs and is refused
	// whole, creating nothing.
	second, done2 := startStream(t, s)
	second.recv <- subscribeRequest(t, packsRequest(t, 2, 10))
	expectStreamCode(t, done2, codes.ResourceExhausted)
	if n := len(cacheEntries(s)); n != 2 {
		t.Fatalf("cache holds %d entries, want 2", n)
	}

	// Packs already cached are free.
	third, done3 := startStream(t, s)
	third.recv <- subscribeRequest(t, packsRequest(t, 2, 0))
	expectNoOffer(t, third, done3)
	third.recv <- &discoveryv3.DiscoveryRequest{TypeUrl: typeUrl, ResourceNames: []string{"p0", "p1"}}
	expectNoOffer(t, third, done3)
}
