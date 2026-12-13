package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"pkg.para.party/certdx/pkg/acme"
	"pkg.para.party/certdx/pkg/domain"
)

// legacyLoad and legacySave are CertStore.Load and CertStore.save of
// certdx v0.10.0, copied verbatim apart from returning the map, so the
// tests below check the file format against the code an operator would
// roll back to.
func legacyLoad(t *testing.T, path string) map[domain.Key]*certStoreEntry {
	t.Helper()
	cfile, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("legacy load: %v", err)
	}
	var raw map[domain.Key]*certStoreEntry
	if err := json.Unmarshal(cfile, &raw); err != nil {
		t.Fatalf("legacy load: unmarshaling cert store: %v", err)
	}
	entries := map[domain.Key]*certStoreEntry{}
	for _, entry := range raw {
		if entry == nil {
			continue
		}
		if !entry.Cert.IsValid() {
			continue
		}
		entry.Domains = domain.Canonical(entry.Domains)
		entries[domain.AsKey(entry.Domains)] = entry
	}
	return entries
}

func legacySave(t *testing.T, path string, entries map[domain.Key]*certStoreEntry) {
	t.Helper()
	jsonBytes, err := json.Marshal(entries)
	if err != nil {
		t.Fatalf("legacy save: %v", err)
	}
	if err := os.WriteFile(path, jsonBytes, 0o600); err != nil {
		t.Fatalf("legacy save: %v", err)
	}
}

// storedCert is what must survive a format round trip unchanged.
type storedCert struct {
	domains     string
	fingerprint [32]byte
	keySum      [32]byte
	validBefore time.Time
}

func summarize(entries []*certStoreEntry) []storedCert {
	out := make([]storedCert, 0, len(entries))
	for _, e := range entries {
		out = append(out, storedCert{
			domains:     strings.Join(e.Domains, ","),
			fingerprint: sha256.Sum256(e.Cert.FullChain),
			keySum:      sha256.Sum256(e.Cert.Key),
			validBefore: e.Cert.ValidBefore.UTC().Truncate(time.Second),
		})
	}
	slices.SortFunc(out, func(a, b storedCert) int { return strings.Compare(a.domains, b.domains) })
	return out
}

func values[K comparable](m map[K]*certStoreEntry) []*certStoreEntry {
	out := make([]*certStoreEntry, 0, len(m))
	for _, v := range m {
		out = append(out, v)
	}
	return out
}

// sampleEntries mints real certificates for a few domain sets, including
// a wildcard and a multi-name set.
func sampleEntries(t *testing.T) []*certStoreEntry {
	t.Helper()
	m := acme.NewMockACME(48 * time.Hour)
	var out []*certStoreEntry
	for _, set := range [][]string{
		{"example.com"},
		{"a.example.com", "b.example.com"},
		{"*.example.com", "example.com"},
		{"www.example.com"},
	} {
		chain, key, err := m.Obtain(context.Background(), set, time.Time{})
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, &certStoreEntry{
			Domains: domain.Canonical(set),
			Cert:    CertT{FullChain: chain, Key: key, ValidBefore: time.Now().Add(24 * time.Hour), RenewAt: time.Now()},
		})
	}
	return out
}

// countingObtainer records orders; any order in these tests is a bug.
type countingObtainer struct{ orders int }

func (c *countingObtainer) Obtain(context.Context, []string, time.Time) ([]byte, []byte, error) {
	c.orders++
	return nil, nil, context.Canceled
}

// startServerOn loads path the way server startup does and checks that
// every loaded entry is served without ordering.
func startServerOn(t *testing.T, path string) *CertDXServer {
	t.Helper()
	s := makeTestServer("", "/", []string{"example.com"})
	s.certStore = &CertStore{path: path, entries: make(map[cacheKey]*certStoreEntry)}
	obtainer := &countingObtainer{}
	s.acme = obtainer
	if err := s.loadCertStore(); err != nil {
		t.Fatalf("loadCertStore: %v", err)
	}
	for _, entry := range s.certCache.entries {
		if obtained, err := s.renew(context.Background(), entry); obtained || err != nil {
			t.Fatalf("renew %v after load: obtained=%v err=%v", entry.domains, obtained, err)
		}
	}
	if obtainer.orders != 0 {
		t.Fatalf("loading the cache placed %d orders, want 0", obtainer.orders)
	}
	return s
}

func TestCertStoreRoundTripLegacyToNewToLegacy(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cache.json")
	legacy := map[domain.Key]*certStoreEntry{}
	for _, e := range sampleEntries(t) {
		legacy[domain.AsKey(e.Domains)] = e
	}
	legacySave(t, path, legacy)
	want := summarize(values(legacy))

	s := startServerOn(t, path)
	if got := summarize(values(s.certStore.entries)); !slices.Equal(got, want) {
		t.Fatalf("new load of legacy file:\n got %v\nwant %v", got, want)
	}

	// Any save switches the file to what this version writes.
	if err := s.certStore.rewrite(); err != nil {
		t.Fatal(err)
	}
	if got := summarize(values(legacyLoad(t, path))); !slices.Equal(got, want) {
		t.Fatalf("legacy load after new save:\n got %v\nwant %v", got, want)
	}
}

func TestMakeCacheKeyIsUnambiguous(t *testing.T) {
	pairs := [][2][]string{
		{{"a.example.com", "b.example.com"}, {"a.example.com\x00b.example.com"}},
		{{"ab", "c"}, {"a", "bc"}},
		{{"1:a"}, {"a"}},
		{{"3:abc"}, {"abc"}},
		{{""}, nil},
	}
	for _, p := range pairs {
		if makeCacheKey(p[0]) == makeCacheKey(p[1]) {
			t.Errorf("makeCacheKey(%q) == makeCacheKey(%q)", p[0], p[1])
		}
	}
	if makeCacheKey([]string{"a.com", "b.com"}) != makeCacheKey([]string{"a.com", "b.com"}) {
		t.Error("makeCacheKey is not deterministic")
	}
}

func TestCertCacheGetSeparatesCollidingLegacyKeys(t *testing.T) {
	cc := makeCertCache()
	set := []string{"a.example.com", "b.example.com"}
	poison := []string{"a.example.com\x00b.example.com"}
	if domain.AsKey(set) != domain.AsKey(poison) {
		t.Fatal("test premise: the legacy key no longer collides")
	}
	if mustGet(t, &cc, poison) == mustGet(t, &cc, set) {
		t.Fatal("colliding sets share one cache entry")
	}
}

// writePoisonedCache writes a v0.10.0 file holding one valid entry and
// one entry whose single name hides a NUL.
func writePoisonedCache(t *testing.T, path string) {
	t.Helper()
	valid := CertT{FullChain: []byte("chain"), Key: []byte("key"), ValidBefore: time.Now().Add(time.Hour)}
	legacySave(t, path, map[domain.Key]*certStoreEntry{
		1: {Domains: []string{"a.example.com", "b.example.com"}, Cert: valid},
		2: {Domains: []string{"a.example.com\x00b.example.com"}, Cert: valid},
	})
}

func TestServerStartupRewritesCacheWithoutDiscardedEntries(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cache.json")
	writePoisonedCache(t, path)

	s := startServerOn(t, path)
	if n := len(s.certCache.entries); n != 1 {
		t.Fatalf("cache holds %d entries, want 1", n)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(data, []byte(`\u0000`)) {
		t.Fatalf("poisoned entry still on disk: %s", data)
	}
	if n := len(legacyLoad(t, path)); n != 1 {
		t.Fatalf("file holds %d entries, want 1", n)
	}
}
