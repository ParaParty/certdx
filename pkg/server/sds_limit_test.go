package server

import (
	"fmt"
	"testing"
	"time"

	discoveryv3 "github.com/envoyproxy/go-control-plane/envoy/service/discovery/v3"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func expectStreamCode(t *testing.T, done chan error, want codes.Code) {
	t.Helper()
	select {
	case err := <-done:
		done <- err // put back first: startStream's cleanup waits on it
		if status.Code(err) != want {
			t.Fatalf("stream ended with %v, want code %s", err, want)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("stream did not end")
	}
}

func cacheEntries(s *CertDXServer) []*certEntry {
	s.certCache.mutex.Lock()
	defer s.certCache.mutex.Unlock()
	out := make([]*certEntry, 0, len(s.certCache.entries))
	for _, e := range s.certCache.entries {
		out = append(out, e)
	}
	return out
}

func packsRequest(t *testing.T, n, from int) map[string][]string {
	t.Helper()
	packs := map[string][]string{}
	for i := from; i < from+n; i++ {
		packs[fmt.Sprintf("p%d", i)] = []string{fmt.Sprintf("d%d.example.com", i)}
	}
	return packs
}

func TestStreamSecretsRejectsOversizedRequestWholesale(t *testing.T) {
	s := newSDSTestServer(t)
	s.Config.GRPCSDSServer.MaxPacksPerStream = 3
	stream, done := startStream(t, s)

	stream.recv <- subscribeRequest(t, packsRequest(t, 4, 0))
	expectStreamCode(t, done, codes.ResourceExhausted)
	if n := len(cacheEntries(s)); n != 0 {
		t.Fatalf("rejected request created %d cache entries", n)
	}
}

func TestStreamSecretsCountsPacksOverTheStream(t *testing.T) {
	s := newSDSTestServer(t)
	s.Config.GRPCSDSServer.MaxPacksPerStream = 3
	stream, done := startStream(t, s)

	// Like Envoy, the first request carries the node metadata for every
	// pack; the server reads it once per stream.
	first := subscribeRequest(t, packsRequest(t, 4, 0))
	first.ResourceNames = []string{"p0", "p1"}
	stream.recv <- first
	expectNoOffer(t, stream, done) // accepted: still running, nothing issued yet
	if n := len(cacheEntries(s)); n != 2 {
		t.Fatalf("first request created %d entries, want 2", n)
	}

	stream.recv <- &discoveryv3.DiscoveryRequest{TypeUrl: typeUrl, ResourceNames: []string{"p0", "p1", "p2", "p3"}}
	expectStreamCode(t, done, codes.ResourceExhausted)

	// The rejected batch created nothing; closing the stream released the
	// first batch's subscriptions too.
	entries := cacheEntries(s)
	if len(entries) != 2 {
		t.Fatalf("cache holds %d entries, want the first batch's 2", len(entries))
	}
	for _, e := range entries {
		if s.isSubscribing(e) {
			t.Fatalf("entry %v still subscribed after the stream ended", e.domains)
		}
	}
}

func TestStreamSecretsDuplicatesAndAcksDoNotCount(t *testing.T) {
	s := newSDSTestServer(t)
	s.Config.GRPCSDSServer.MaxPacksPerStream = 2
	withCert(t, s, []string{"a.example.com"}, time.Now())
	stream, done := startStream(t, s)

	req := subscribeRequest(t, map[string][]string{"a": {"a.example.com"}, "b": {"b.example.com"}})
	req.ResourceNames = []string{"a", "a", "b", "b"}
	stream.recv <- req
	_, version := recvOffer(t, stream)

	// Repeated ACKs for packs the stream already holds.
	for range 3 {
		ack := subscribeRequest(t, map[string][]string{"a": {"a.example.com"}, "b": {"b.example.com"}})
		ack.VersionInfo = version
		stream.recv <- ack
	}
	expectNoOffer(t, stream, done)
}
