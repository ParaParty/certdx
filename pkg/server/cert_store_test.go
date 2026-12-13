package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

	"pkg.para.party/certdx/pkg/acme"
	"pkg.para.party/certdx/pkg/domain"
)

func makeTempCertStore(t *testing.T) *CertStore {
	t.Helper()
	return &CertStore{
		path:    filepath.Join(t.TempDir(), "cache.json"),
		entries: make(map[cacheKey]*certStoreEntry),
	}
}

// reloadCertStore reads back what is on disk at cs.path.
func reloadCertStore(t *testing.T, cs *CertStore) *CertStore {
	t.Helper()
	cs2 := &CertStore{path: cs.path, entries: make(map[cacheKey]*certStoreEntry)}
	if err := cs2.Load(); err != nil {
		t.Fatalf("Load: %v", err)
	}
	return cs2
}

func TestCertStoreLoadMissingFile(t *testing.T) {
	cs := makeTempCertStore(t)
	err := cs.Load()
	if !os.IsNotExist(err) {
		t.Fatalf("expected os.ErrNotExist, got %v", err)
	}
}

func TestCertStoreLoadCorruptedJSON(t *testing.T) {
	cs := makeTempCertStore(t)
	if err := os.WriteFile(cs.path, []byte("{invalid json"), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	err := cs.Load()
	if err == nil {
		t.Fatal("expected error on corrupted JSON")
	}
}

func TestCertStoreLoadValid(t *testing.T) {
	cs := makeTempCertStore(t)

	entry := &certStoreEntry{
		Domains: []string{"example.com"},
		Cert:    mintCert(t, time.Hour, "example.com"),
	}
	data := map[domain.Key]*certStoreEntry{
		domain.AsKey(entry.Domains): entry,
	}
	b, err := json.Marshal(data)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if err := os.WriteFile(cs.path, b, 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}

	if err := cs.Load(); err != nil {
		t.Fatalf("Load: %v", err)
	}

	key := makeCacheKey([]string{"example.com"})
	loaded, ok := cs.entries[key]
	if !ok {
		t.Fatal("entry not found after load")
	}
	if !bytes.Equal(loaded.Cert.FullChain, entry.Cert.FullChain) {
		t.Fatalf("fullchain: got %q", loaded.Cert.FullChain)
	}
}

func TestCertStoreLoadSkipsNullEntries(t *testing.T) {
	cs := makeTempCertStore(t)

	raw := map[string]*certStoreEntry{
		"1": {Domains: []string{"example.com"}, Cert: mintCert(t, time.Hour, "example.com")},
		"2": nil,
	}
	b, err := json.Marshal(raw)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if err := os.WriteFile(cs.path, b, 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}

	if err := cs.Load(); err != nil {
		t.Fatalf("Load: %v", err)
	}
	if len(cs.entries) != 1 {
		t.Fatalf("entries = %d, want 1", len(cs.entries))
	}
}

func TestCertStoreLoadCanonicalizesLegacyEntries(t *testing.T) {
	cs := makeTempCertStore(t)

	raw := map[string]*certStoreEntry{
		"1": {Domains: []string{"www.example.com", "Example.com."}, Cert: mintCert(t, time.Hour, "example.com", "www.example.com")},
	}
	b, err := json.Marshal(raw)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if err := os.WriteFile(cs.path, b, 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}

	if err := cs.Load(); err != nil {
		t.Fatalf("Load: %v", err)
	}
	want := []string{"example.com", "www.example.com"}
	loaded, ok := cs.entries[makeCacheKey(want)]
	if !ok {
		t.Fatal("legacy entry not keyed by its canonical domain set")
	}
	if !slices.Equal(loaded.Domains, want) {
		t.Fatalf("domains: got %q want %q", loaded.Domains, want)
	}
}

func TestCertStoreSaveAndLoad(t *testing.T) {
	cs := makeTempCertStore(t)

	entry := &certStoreEntry{
		Domains: []string{"a.com", "b.com"},
		Cert:    mintCert(t, 2*time.Hour, "a.com", "b.com"),
	}
	if err := cs.saveEntry(entry); err != nil {
		t.Fatalf("saveEntry: %v", err)
	}

	// Check file permissions.
	st, err := os.Stat(cs.path)
	if err != nil {
		t.Fatalf("stat: %v", err)
	}
	if mode := st.Mode().Perm(); mode != 0o600 {
		t.Fatalf("perm: got %o want 0600", mode)
	}

	// Reload into a fresh store.
	cs2 := reloadCertStore(t, cs)
	key := makeCacheKey([]string{"a.com", "b.com"})
	loaded, ok := cs2.entries[key]
	if !ok {
		t.Fatal("entry not found after reload")
	}
	if !bytes.Equal(loaded.Cert.FullChain, entry.Cert.FullChain) || !bytes.Equal(loaded.Cert.Key, entry.Cert.Key) {
		t.Fatalf("cert data mismatch: fc=%q k=%q", loaded.Cert.FullChain, loaded.Cert.Key)
	}
}

func TestCertStoreConcurrentSaves(t *testing.T) {
	cs := makeTempCertStore(t)

	var wg sync.WaitGroup
	for i := range 10 {
		wg.Go(func() {
			err := cs.saveEntry(&certStoreEntry{
				Domains: []string{fmt.Sprintf("d%d.example.com", i)},
				Cert:    mintCert(t, time.Hour, fmt.Sprintf("d%d.example.com", i)),
			})
			if err != nil {
				t.Errorf("saveEntry: %v", err)
			}
		})
	}
	wg.Wait()

	if n := len(reloadCertStore(t, cs).entries); n != 10 {
		t.Fatalf("persisted %d entries, want 10", n)
	}
}

func TestRenewPersistsCert(t *testing.T) {
	s := makeTestServer("", "/", []string{"example.com"})
	s.certStore = makeTempCertStore(t)
	s.acme = acme.NewMockACME(48 * time.Hour)

	entry := newCertEntry([]string{"example.com"})
	if obtained, err := s.renew(context.Background(), entry); err != nil || !obtained {
		t.Fatalf("renew: obtained=%v err=%v", obtained, err)
	}

	if _, ok := reloadCertStore(t, s.certStore).entries[makeCacheKey([]string{"example.com"})]; !ok {
		t.Fatal("obtained cert was not persisted")
	}
}

// mintCert issues a real cert for names, as the mock CA would, valid for
// validFor. Entries must hold one to survive CertStore.load.
func mintCert(t *testing.T, validFor time.Duration, names ...string) CertT {
	t.Helper()
	chain, key, err := acme.NewMockACME(validFor+time.Hour).Obtain(t.Context(), names, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	return CertT{FullChain: chain, Key: key, ValidBefore: time.Now().Add(validFor), RenewAt: time.Now()}
}
