package client

import (
	"bytes"
	"net"
	"sync/atomic"
	"testing"
	"time"

	discoveryv3 "github.com/envoyproxy/go-control-plane/envoy/service/discovery/v3"
	secretv3 "github.com/envoyproxy/go-control-plane/envoy/service/secret/v3"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/anypb"

	"pkg.para.party/certdx/pkg/config"
	"pkg.para.party/certdx/pkg/mtls"
	"pkg.para.party/certdx/pkg/paths"
	"pkg.para.party/certdx/pkg/tools"
)

// Start two real loopback mTLS SDS services. The first primary connection
// fails deliberately, then it stays up for a controlled sequence of updates.
type checkSDS struct {
	secretv3.UnimplementedSecretDiscoveryServiceServer
	primary bool
	count   atomic.Int32
	offer   chan *discoveryv3.DiscoveryResponse
	ack     chan *discoveryv3.DiscoveryRequest
	ended   chan struct{}
}

func (s *checkSDS) StreamSecrets(stream secretv3.SecretDiscoveryService_StreamSecretsServer) error {
	if _, err := stream.Recv(); err != nil {
		return err
	}
	if s.count.Add(1) == 1 && s.primary {
		return status.Error(codes.Unavailable, "initial unavailability")
	}
	defer func() {
		select {
		case s.ended <- struct{}{}:
		default:
		}
	}()
	for {
		select {
		case <-stream.Context().Done():
			return stream.Context().Err()
		case o := <-s.offer:
			if err := stream.Send(o); err != nil {
				return err
			}
			a, err := stream.Recv()
			if err != nil {
				return err
			}
			select {
			case s.ack <- a:
			case <-stream.Context().Done():
				return stream.Context().Err()
			}
		}
	}
}

func startReviewSDS(t *testing.T, primary bool, target *config.ClientGRPCServer) *checkSDS {
	t.Helper()
	file, err := paths.MtlsBundlePath("reviewserver")
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := mtls.LoadServer(file)
	if err != nil {
		t.Fatal(err)
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	g := grpc.NewServer(grpc.Creds(credentials.NewTLS(cfg)))
	s := &checkSDS{
		primary: primary,
		offer:   make(chan *discoveryv3.DiscoveryResponse),
		ack:     make(chan *discoveryv3.DiscoveryRequest, 1),
		ended:   make(chan struct{}, 2),
	}
	secretv3.RegisterSecretDiscoveryServiceServer(g, s)
	go g.Serve(l)
	t.Cleanup(g.Stop)
	target.Server = l.Addr().String()
	target.PEM, err = paths.MtlsBundlePath("reviewclient")
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func reviewClient(t *testing.T) (*checkSDS, *checkSDS, chan []byte) {
	t.Helper()
	paths.SetDataDir(t.TempDir())
	t.Cleanup(func() { paths.SetDataDir("") })
	if err := tools.MakeCA("test", "test"); err != nil {
		t.Fatal(err)
	}
	if err := tools.MakeServerCert("reviewserver", "test", "srv", []string{"127.0.0.1"}); err != nil {
		t.Fatal(err)
	}
	if err := tools.MakeClientCert("reviewclient", "test", "cli", nil); err != nil {
		t.Fatal(err)
	}
	d := MakeCertDXClientDaemon()
	d.Config.Common.RetryCount = 1
	d.Config.Common.ReconnectDuration = 150 * time.Millisecond
	primary := startReviewSDS(t, true, &d.Config.GRPC.MainServer)
	standby := startReviewSDS(t, false, &d.Config.GRPC.StandbyServer)
	got := make(chan []byte, 8)
	if err := d.AddCertToWatchOpt("web", []string{"web.example.com"}, []WatchingCertsOption{
		WithCertificateHandlerOption(func(chain, _ []byte, _ *config.ClientCertificate) { got <- chain })}); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- d.GRPCMain() }()
	t.Cleanup(func() {
		d.Stop()
		select {
		case err := <-done:
			if err != nil {
				t.Error(err)
			}
		case <-time.After(4 * time.Second):
			t.Error("client shutdown blocked")
		}
	})
	return primary, standby, got
}

func pushReviewCert(t *testing.T, s *checkSDS, v string, valid bool) []byte {
	t.Helper()
	name := "web.example.com"
	if !valid {
		name = "other.example.com"
	}
	fc, key := mockCert(t, name)
	secret, err := anypb.New(secretResp(t, "web", v, fc, key).Secret)
	if err != nil {
		t.Fatal(err)
	}
	select {
	case s.offer <- &discoveryv3.DiscoveryResponse{VersionInfo: v, TypeUrl: typeUrl, Resources: []*anypb.Any{secret}}:
	case <-time.After(5 * time.Second):
		t.Fatalf("%s stream not ready", v)
	}
	return fc
}

func checkReviewResponse(t *testing.T, s *checkSDS, want string, rejected bool) {
	t.Helper()
	select {
	case a := <-s.ack:
		if a.VersionInfo != want || (a.ErrorDetail != nil) != rejected || (rejected && a.ErrorDetail.Code != int32(codes.InvalidArgument)) || len(a.ResourceNames) != 1 || a.ResourceNames[0] != "web" {
			t.Fatalf("wrong reply, version=%q err=%v", a.VersionInfo, a.ErrorDetail)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("no ACK or NACK")
	}
}

func reviewDelivered(t *testing.T, got chan []byte, fc []byte) {
	t.Helper()
	select {
	case cert := <-got:
		if !bytes.Equal(fc, cert) {
			t.Fatal("unexpected cert update")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("update not delivered")
	}
}

func TestReviewStandbySurvivesNACK(t *testing.T) {
	primary, standby, got := reviewClient(t)
	fc := pushReviewCert(t, standby, "s1", true)
	checkReviewResponse(t, standby, "s1", false)
	reviewDelivered(t, got, fc)
	for _, v := range []string{"p1", "p2"} {
		pushReviewCert(t, primary, v, false)
		checkReviewResponse(t, primary, "", true)
	}
	fc = pushReviewCert(t, standby, "s2", true)
	checkReviewResponse(t, standby, "s2", false)
	reviewDelivered(t, got, fc)
	select {
	case <-standby.ended:
		t.Fatal("standby lost on NACK")
	default:
	}
	fc = pushReviewCert(t, primary, "p3", true)
	checkReviewResponse(t, primary, "p3", false)
	reviewDelivered(t, got, fc)
	select {
	case <-standby.ended:
	case <-time.After(3 * time.Second):
		t.Fatal("good primary did not stop standby")
	}
	pushReviewCert(t, primary, "p4", false)
	checkReviewResponse(t, primary, "p3", true)
	if len(got) != 0 {
		t.Error("invalid update delivered")
	}
	if standby.count.Load() != 1 || primary.count.Load() != 2 {
		t.Error("unexpected connection count")
	}
}
