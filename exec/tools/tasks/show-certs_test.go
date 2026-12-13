package tasks

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"pkg.para.party/certdx/pkg/paths"
)

// show-certs is read-only: even a cache holding entries the server would
// discard (expired, or poisoned before names were validated) must be left
// byte for byte as it is, since a running server may be writing it.
func TestShowCertsDoesNotWriteCache(t *testing.T) {
	dir := t.TempDir()
	t.Cleanup(func() { paths.SetDataDir("") })

	cert := func(validBefore time.Time) map[string]any {
		return map[string]any{"fullChain": []byte("chain"), "key": []byte("key"), "validBefore": validBefore}
	}
	data, err := json.Marshal(map[string]any{
		"1": map[string]any{"domains": []string{"a.example.com", "b.example.com"}, "cert": cert(time.Now().Add(time.Hour))},
		"2": map[string]any{"domains": []string{"a.example.com\x00b.example.com"}, "cert": cert(time.Now().Add(time.Hour))},
		"3": map[string]any{"domains": []string{"old.example.com"}, "cert": cert(time.Now().Add(-time.Hour))},
	})
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, paths.ServerCacheFile)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}

	if err := ShowCerts("show-certs", []string{"--data-dir", dir}); err != nil {
		t.Fatalf("ShowCerts: %v", err)
	}
	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(after, data) {
		t.Fatal("show-certs modified cache.json")
	}
}
