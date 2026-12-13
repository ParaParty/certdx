package client

import (
	"context"
	"errors"
	"testing"
	"time"

	discoveryv3 "github.com/envoyproxy/go-control-plane/envoy/service/discovery/v3"
	rpcstatus "google.golang.org/genproto/googleapis/rpc/status"
	"google.golang.org/grpc/codes"
)

type reviewAckGate struct {
	started    chan struct{}
	sendResult chan error
}

func (g *reviewAckGate) Send(_ *discoveryv3.DiscoveryRequest) error {
	close(g.started)
	return <-g.sendResult
}

func TestReviewAckBarrier(t *testing.T) {
	for _, tc := range []struct {
		name       string
		nack, fail bool
	}{
		{"NACK", true, false}, {"failure", false, true}, {"success", false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := &CertDXgRPCClient{}
			prev := make(chan struct{})
			c.Received.Store(&prev)
			gate := &reviewAckGate{make(chan struct{}), make(chan error, 1)}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			ack := make(chan *discoveryv3.DiscoveryRequest, 1)
			errs := make(chan error, 1)
			done := make(chan struct{})
			go func() { defer close(done); c.sendAcks(ctx, gate, ack, errs) }()
			a := &discoveryv3.DiscoveryRequest{VersionInfo: "v1"}
			if tc.nack {
				a.ErrorDetail = &rpcstatus.Status{Code: int32(codes.InvalidArgument)}
			}
			ack <- a
			select {
			case <-gate.started:
			case <-time.After(time.Second):
				t.Fatal("send not attempted")
			}
			select {
			case <-prev:
				t.Error("premature recovery while Send is blocked")
			default:
			}
			if tc.fail {
				failure := errors.New("cancelled send")
				gate.sendResult <- failure
				select {
				case err := <-errs:
					if !errors.Is(err, failure) {
						t.Errorf("wrong send error: %v", err)
					}
				case <-time.After(time.Second):
					t.Fatal("send error not reported")
				}
			} else {
				gate.sendResult <- nil
				if !tc.nack {
					select {
					case <-prev:
					case <-time.After(time.Second):
						t.Fatal("successful ACK not signalled")
					}
				}
			}
			cancel()
			select {
			case <-done:
			case <-time.After(time.Second):
				t.Fatal("sender stuck")
			}
			closed := false
			select {
			case <-prev:
				closed = true
			default:
			}
			if want := !tc.nack && !tc.fail; closed != want || (c.Received.Load() != &prev) != want {
				t.Errorf("received signal wrong, closed=%v want %v", closed, want)
			}
		})
	}
}
