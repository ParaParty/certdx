package server

import (
	"errors"
	"sync"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
)

func TestReviewColdStartBudget(t *testing.T) {
	s := newSDSTestServer(t)
	clock := &fakeClock{t: time.Unix(500, 0)}
	s.certCache.now = clock.now
	for range 2 {
		stream, done := startStream(t, s)
		stream.recv <- subscribeRequest(t, packsRequest(t, 61, 0))
		expectStreamCode(t, done, codes.ResourceExhausted)
		if len(cacheEntries(s)) != 0 {
			t.Fatal("partial creation")
		}
		clock.advance(2 * time.Hour)
	}
	sets := make([][]string, 60)
	for i := range sets {
		sets[i] = set(i)
	}
	if _, err := s.admit(sets); err != nil {
		t.Fatal(err)
	}
	if _, err := s.admit(sets); err != nil {
		t.Fatal("repeat denied", err)
	}
}

func TestReviewConcurrentBatches(t *testing.T) {
	c := makeCertCache()
	c.now = func() time.Time { return time.Unix(300, 0) }
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Go(func() {
			sets := [][]string{set(0), set(1 + i), set(0)}
			for j := range 3 {
				ent, err := c.admit(sets, 10, 10)
				if errors.Is(err, errPackBudget) {
					continue
				}
				if err != nil || ent[0] != ent[2] {
					t.Errorf("batch %d unexpected admission %v", j, err)
				}
			}
		})
	}
	wg.Wait()
	if len(c.entries) != 10 || c.newPackTokens != 0 {
		t.Errorf("entries=%d remaining=%g", len(c.entries), c.newPackTokens)
	}
}
