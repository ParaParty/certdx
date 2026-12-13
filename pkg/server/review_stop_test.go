package server

import (
	"context"
	"errors"
	"net/http/httptest"
	"testing"
)

// A request admitted before Stop may reach the renewal path after Stop.
func TestReviewShutdownAtRenewal(t *testing.T) {
	g := newGatedObtainer()
	close(g.release)
	s := makePermitTestServer(t, 1, g)
	r := httptest.NewRequest("POST", "/", nil)
	e := newCertEntry([]string{"a.example.com"})
	s.Stop()
	_, err := s.renewForRequest(r, e)
	if !errors.Is(err, context.Canceled) || g.orders.Load() != 0 {
		t.Errorf("renew after Stop: orders=%d err=%v", g.orders.Load(), err)
	}
	assertNoBackoff(t, e)
	assertPermitsFree(t, s)
}
