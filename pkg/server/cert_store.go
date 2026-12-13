package server

import (
	"encoding/json"
	"fmt"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"

	"pkg.para.party/certdx/pkg/certverify"
	"pkg.para.party/certdx/pkg/domain"
	"pkg.para.party/certdx/pkg/logging"
	"pkg.para.party/certdx/pkg/paths"
	"pkg.para.party/certdx/pkg/utils"
)

type certStoreEntry struct {
	Domains []string `json:"domains"`
	Cert    CertT    `json:"cert"`
}

// CertStore handles persistent storage of obtained certificates as the
// server's cache.json file.
type CertStore struct {
	path string

	mu      sync.Mutex // serializes saveEntry
	entries map[cacheKey]*certStoreEntry
}

// NewCertStore constructs a CertStore backed by the default cache.json path.
func NewCertStore() (*CertStore, error) {
	path, err := paths.ServerCachePath()
	if err != nil {
		return nil, fmt.Errorf("resolve cert store path: %w", err)
	}
	return &CertStore{
		path:    path,
		entries: make(map[cacheKey]*certStoreEntry),
	}, nil
}

// Load reads and unmarshals the persisted certificate store. It returns
// os.ErrNotExist when the backing file hasn't been created yet.
// Expired certificates and entries with invalid domains are discarded,
// and keys are re-generated from each entry's domains, so the keys
// written in the file are never trusted. Load never writes the file:
// read-only callers such as certdx_tools show-certs use it too.
func (s *CertStore) Load() error {
	_, err := s.load()
	return err
}

// load is Load that also reports how many stored entries it discarded,
// so server startup can rewrite the file without them.
func (s *CertStore) load() (dropped int, err error) {
	if !paths.FileExists(s.path) {
		return 0, os.ErrNotExist
	}

	cfile, err := os.ReadFile(s.path)
	if err != nil {
		return 0, fmt.Errorf("opening cert store: %w", err)
	}

	// The file's keys are ignored; see save for what they hold.
	var raw map[string]*certStoreEntry
	if err := json.Unmarshal(cfile, &raw); err != nil {
		return 0, fmt.Errorf("unmarshaling cert store: %w", err)
	}

	for _, entry := range raw {
		if entry == nil {
			dropped++
			continue
		}
		if !entry.Cert.IsValid() {
			logging.Info("Discarding expired cert for domains: %v", entry.Domains)
			dropped++
			continue
		}
		if err := domain.ValidateNames(entry.Domains); err != nil {
			logging.Warn("Discarding cached cert with invalid domains %q: %s", entry.Domains, err)
			dropped++
			continue
		}
		// The same checks as for a fresh order; a cert failing them is
		// ordered again rather than served.
		if _, err := certverify.Issued(entry.Cert.FullChain, entry.Cert.Key, entry.Domains); err != nil {
			logging.Warn("Discarding cached cert for domains %v: %s", entry.Domains, err)
			dropped++
			continue
		}
		entry.Domains = domain.Canonical(entry.Domains)
		key := makeCacheKey(entry.Domains)
		if _, dup := s.entries[key]; dup {
			// Two stored entries for one canonical set; keep one.
			dropped++
		}
		s.entries[key] = entry
	}

	return dropped, nil
}

// rewrite saves the loaded entries back to the file, dropping whatever
// load discarded. Only server startup calls it.
func (s *CertStore) rewrite() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.save()
}

// save writes every entry to the file. The file stays a JSON object keyed
// by decimal integers, the format of v0.10.0 and earlier, so an older
// certdx_server rolled back onto it still loads every entry instead of
// discarding the cache and re-ordering all certificates. The integers are
// just 1..n in key order: unique, so no entry overwrites another, and
// never read back.
func (s *CertStore) save() error {
	keys := make([]cacheKey, 0, len(s.entries))
	for k := range s.entries {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	out := make(map[string]*certStoreEntry, len(keys))
	for i, k := range keys {
		out[strconv.Itoa(i+1)] = s.entries[k]
	}

	jsonBytes, err := json.Marshal(out)
	if err != nil {
		return fmt.Errorf("marshal cert store: %w", err)
	}

	if err := utils.WriteFileAtomic(s.path, jsonBytes, 0o600); err != nil {
		return fmt.Errorf("write cert store: %w", err)
	}

	return nil
}

// saveEntry records fe and rewrites cache.json. Safe for concurrent use.
func (s *CertStore) saveEntry(fe *certStoreEntry) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.entries[makeCacheKey(fe.Domains)] = fe
	return s.save()
}

func (s *CertStore) PrintCertInfo() {
	fmt.Println()

	if len(s.entries) == 0 {
		fmt.Println("No valid cert in cache")
		return
	}

	for _, cert := range s.entries {
		fmt.Printf("\nDomains:     %s\nRenewAt:     %s\nValidBefore: %s\n", strings.Join(cert.Domains, ", "), cert.Cert.RenewAt, cert.Cert.ValidBefore)
	}
}
