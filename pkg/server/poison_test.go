package server

import (
	"bytes"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"pkg.para.party/certdx/pkg/acme"
	"pkg.para.party/certdx/pkg/api"
	"pkg.para.party/certdx/pkg/domain"
)

// postDomains sends one HTTP cert request for domains to s.
func postDomains(t *testing.T, s *CertDXServer, domains []string) *httptest.ResponseRecorder {
	t.Helper()
	body, err := json.Marshal(api.HttpCertReq{Domains: domains})
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest("POST", "/", bytes.NewReader(body))
	w := httptest.NewRecorder()
	var rw http.ResponseWriter = w
	s.handleCertReq(&rw, req)
	return w
}

func leafDNSNames(t *testing.T, fullchain []byte) []string {
	t.Helper()
	block, _ := pem.Decode(fullchain)
	if block == nil {
		t.Fatal("no PEM block in fullchain")
	}
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return leaf.DNSNames
}

// The audit's V1 attack: a single name holding a NUL hashed to the same
// cache key as the two-name set, so whoever asked first decided which
// certificate the other got. The poisoned request must now be refused
// before it reaches the cache, and the real set must get its own cert.
func TestHandleCertReqRejectsNULPoisoning(t *testing.T) {
	s := makeTestServer("", "/", []string{"example.com"})
	s.certStore = makeTempCertStore(t)
	s.acme = acme.NewMockACME(48 * time.Hour)

	poison := []string{"a.example.com\x00b.example.com"}
	if w := postDomains(t, s, poison); w.Code != http.StatusBadRequest {
		t.Fatalf("poisoned request: got status %d want %d", w.Code, http.StatusBadRequest)
	}
	if n := len(s.certCache.entries); n != 0 {
		t.Fatalf("poisoned request created %d cache entries", n)
	}

	legit := []string{"a.example.com", "b.example.com"}
	w := postDomains(t, s, legit)
	if w.Code != http.StatusOK {
		t.Fatalf("legit request: got status %d want %d", w.Code, http.StatusOK)
	}
	var resp api.HttpCertResp
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if got := leafDNSNames(t, resp.FullChain); !slices.Equal(domain.Canonical(got), legit) {
		t.Fatalf("legit request got cert for %q, want %q", got, legit)
	}
}

func TestHandleCertReqRejectsInvalidNames(t *testing.T) {
	for _, domains := range [][]string{
		{"exa mple.com"},
		{"a..example.com"},
		{"a*.example.com"},
		{"example.com", ""},
	} {
		s := makeTestServer("", "/", []string{"example.com"})
		if w := postDomains(t, s, domains); w.Code != http.StatusBadRequest {
			t.Errorf("domains %q: got status %d want %d", domains, w.Code, http.StatusBadRequest)
		}
		if n := len(s.certCache.entries); n != 0 {
			t.Errorf("domains %q created %d cache entries", domains, n)
		}
	}
}

func TestStreamSecretsRejectsInvalidNames(t *testing.T) {
	s := newSDSTestServer(t)
	stream, done := startStream(t, s)

	stream.recv <- subscribeRequest(t, map[string][]string{"pack": {"a.example.com\x00b.example.com"}})
	select {
	case err := <-done:
		done <- err // put back first: startStream's cleanup waits on it
		if status.Code(err) != codes.InvalidArgument {
			t.Fatalf("err = %v, want code InvalidArgument", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("stream did not end")
	}
	s.certCache.mutex.Lock()
	n := len(s.certCache.entries)
	s.certCache.mutex.Unlock()
	if n != 0 {
		t.Fatalf("invalid pack created %d cache entries", n)
	}
}

// A cache.json written before validation existed may hold a poisoned
// entry; loading it must keep only the valid ones.
func TestCertStoreLoadDropsInvalidDomains(t *testing.T) {
	cs := makeTempCertStore(t)
	valid := CertT{FullChain: []byte("chain"), Key: []byte("key"), ValidBefore: time.Now().Add(time.Hour)}
	raw := map[string]*certStoreEntry{
		"1": {Domains: []string{"a.example.com", "b.example.com"}, Cert: valid},
		"2": {Domains: []string{"a.example.com\x00b.example.com"}, Cert: valid},
	}
	data, err := json.Marshal(raw)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cs.path, data, 0o600); err != nil {
		t.Fatal(err)
	}

	if err := cs.Load(); err != nil {
		t.Fatalf("Load: %v", err)
	}
	if n := len(cs.entries); n != 1 {
		t.Fatalf("loaded %d entries, want 1", n)
	}
	if _, ok := cs.entries[domain.AsKey([]string{"a.example.com", "b.example.com"})]; !ok {
		t.Fatal("valid entry was dropped")
	}
}
