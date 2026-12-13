package client

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	tlsv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/transport_sockets/tls/v3"
	discoveryv3 "github.com/envoyproxy/go-control-plane/envoy/service/discovery/v3"
	"google.golang.org/grpc/codes"

	"pkg.para.party/certdx/pkg/acme"
	"pkg.para.party/certdx/pkg/api"
	"pkg.para.party/certdx/pkg/config"
	"pkg.para.party/certdx/pkg/domain"
)

func mockCert(t *testing.T, names ...string) (chain, key []byte) {
	t.Helper()
	chain, key, err := acme.NewMockACME(time.Hour).Obtain(context.Background(), names, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	return chain, key
}

// The audit's case: the server hands out a cert for other names.
func TestRunOnceRejectsCertForOtherDomains(t *testing.T) {
	chain, key := mockCert(t, "evil.example.com")
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(api.HttpCertResp{FullChain: chain, Key: key})
	}))
	defer server.Close()

	dir := t.TempDir()
	daemon := MakeCertDXClientDaemon()
	daemon.Config.Common.RetryCount = 0
	daemon.Config.Http.MainServer.Url = server.URL
	daemon.Config.Certificates = []config.ClientCertificate{{
		Name: "web", Domains: []string{"web.example.com"},
		Actions: []config.UpdateActionConfig{&config.FileAction{SavePath: dir}},
	}}
	if err := daemon.ClientInit(); err != nil {
		t.Fatal(err)
	}
	err := daemon.RunOnce()
	if err == nil || !strings.Contains(err.Error(), "certificate does not match the request") {
		t.Fatalf("RunOnce error = %v, want the mismatch", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "web.pem")); !os.IsNotExist(err) {
		t.Fatalf("rejected cert was written (stat err %v)", err)
	}
}

func startWatching(t *testing.T, daemon *CertDXClientDaemon, cert *watchingCert) {
	t.Helper()
	daemon.wg.Add(1)
	go daemon.watchUpdate(cert)
	t.Cleanup(func() {
		daemon.Stop()
		daemon.wg.Wait()
	})
}

func TestWatchUpdateRejectsMismatchedCert(t *testing.T) {
	daemon := MakeCertDXClientDaemon()
	domains := []string{"a.example.com"}
	got := make(chan []byte, 4)
	if err := daemon.AddCertToWatchOpt("a", domains, []WatchingCertsOption{
		WithCertificateHandlerOption(func(fullchain, _ []byte, _ *config.ClientCertificate) { got <- fullchain }),
	}); err != nil {
		t.Fatal(err)
	}
	cert := daemon.certs[domain.AsKey(domains)]
	startWatching(t, daemon, cert)

	parentChain, parentKey := mockCert(t, "example.com")
	extraChain, extraKey := mockCert(t, "a.example.com", "b.example.com")
	goodChain, goodKey := mockCert(t, "a.example.com")
	cert.UpdateChan <- certData{Domains: domains, Fullchain: parentChain, Key: parentKey}
	cert.UpdateChan <- certData{Domains: domains, Fullchain: extraChain, Key: extraKey}
	cert.UpdateChan <- certData{Domains: domains, Fullchain: goodChain, Key: goodKey}

	select {
	case delivered := <-got:
		if string(delivered) != string(goodChain) {
			t.Fatal("a mismatched cert reached the handler")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("the matching cert was not delivered")
	}
}

// Bytes never accepted (parsed == nil) count as a change once they pass.
func TestWatchUpdateAcceptsSameBytesNeverServed(t *testing.T) {
	daemon := MakeCertDXClientDaemon()
	domains := []string{"a.example.com"}
	got := make(chan []byte, 1)
	if err := daemon.AddCertToWatchOpt("a", domains, []WatchingCertsOption{
		WithCertificateHandlerOption(func(fullchain, _ []byte, _ *config.ClientCertificate) { got <- fullchain }),
	}); err != nil {
		t.Fatal(err)
	}
	cert := daemon.certs[domain.AsKey(domains)]
	chain, key := mockCert(t, "a.example.com")
	cert.Data.Store(&certData{Domains: domains, Fullchain: chain, Key: key}) // as loaded, unverified
	startWatching(t, daemon, cert)

	cert.UpdateChan <- certData{Domains: domains, Fullchain: chain, Key: key}
	select {
	case <-got:
	case <-time.After(2 * time.Second):
		t.Fatal("same bytes, now verified, were not delivered")
	}
	if _, err := daemon.GetCertificate(context.Background(), domain.AsKey(domains)); err != nil {
		t.Fatalf("GetCertificate: %v", err)
	}
}

func TestClientInitDoesNotServeBadSavedCert(t *testing.T) {
	dir := t.TempDir()
	chain, key := mockCert(t, "other.example.com")
	for name, data := range map[string][]byte{"web.pem": chain, "web.key": key} {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	daemon := MakeCertDXClientDaemon()
	domains := []string{"web.example.com"}
	daemon.Config.Certificates = []config.ClientCertificate{{
		Name: "web", Domains: domains,
		Actions: []config.UpdateActionConfig{&config.FileAction{SavePath: dir}},
	}}
	if err := daemon.ClientInit(); err != nil {
		t.Fatal(err)
	}
	if _, err := daemon.GetCertificate(context.Background(), domain.AsKey(domains)); err == nil {
		t.Fatal("a saved cert for other names is served")
	}
	cert := daemon.certs[domain.AsKey(domains)]
	if d := cert.Data.Load(); string(d.Fullchain) != string(chain) {
		t.Fatal("saved bytes were not kept for change detection")
	}

	got := make(chan []byte, 1)
	cert.UpdateHandlers = append(cert.UpdateHandlers, func(fullchain, _ []byte, _ *config.ClientCertificate) { got <- fullchain })
	startWatching(t, daemon, cert)
	goodChain, goodKey := mockCert(t, "web.example.com")
	cert.UpdateChan <- certData{Domains: domains, Fullchain: goodChain, Key: goodKey}
	select {
	case <-got:
	case <-time.After(2 * time.Second):
		t.Fatal("a good cert after a bad saved one was not delivered")
	}
	if _, err := daemon.GetCertificate(context.Background(), domain.AsKey(domains)); err != nil {
		t.Fatalf("GetCertificate: %v", err)
	}
}

func secretResp(t *testing.T, name, version string, chain, key []byte) respData {
	t.Helper()
	return respData{Version: version, Secret: &tlsv3.Secret{
		Name: name,
		Type: &tlsv3.Secret_TlsCertificate{TlsCertificate: &tlsv3.TlsCertificate{
			CertificateChain: &corev3.DataSource{Specifier: &corev3.DataSource_InlineBytes{InlineBytes: chain}},
			PrivateKey:       &corev3.DataSource{Specifier: &corev3.DataSource_InlineBytes{InlineBytes: key}},
		}},
	}}
}

func TestHandleCertNACKsBadCertAndSignalsOnlyAfterACK(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	daemon := MakeCertDXClientDaemon()
	cert := &watchingCert{
		Config:     config.ClientCertificate{Name: "web", Domains: []string{"web.example.com"}},
		UpdateChan: make(chan certData, 1),
	}
	c := &CertDXgRPCClient{server: &config.ClientGRPCServer{Server: "main:443"}, verify: daemon.verifyCertData}
	received := make(chan struct{})
	c.Received.Store(&received)
	resp := make(chan respData)
	ack := make(chan *discoveryv3.DiscoveryRequest)
	errChan := make(chan error, 1)
	stream := &fakeAckStream{sent: make(chan *discoveryv3.DiscoveryRequest, 4)}
	go c.handleCert(ctx, cert, resp, ack, errChan)
	go c.sendAcks(ctx, stream, ack, errChan)

	expectAck := func(version string, nack bool) {
		t.Helper()
		select {
		case a := <-stream.sent:
			if a.VersionInfo != version || (a.ErrorDetail != nil) != nack {
				t.Fatalf("got version %q error %v, want version %q nack=%v", a.VersionInfo, a.ErrorDetail, version, nack)
			}
			if nack && a.ErrorDetail.Code != int32(codes.InvalidArgument) {
				t.Fatalf("NACK code %d", a.ErrorDetail.Code)
			}
		case err := <-errChan:
			t.Fatalf("stream failed: %v", err)
		case <-time.After(2 * time.Second):
			t.Fatal("no response sent")
		}
	}
	receivedClosed := func() bool {
		select {
		case <-*c.Received.Load():
			return true
		default:
			return false
		}
	}

	// A bad first cert: NACK naming no accepted version, nothing queued,
	// and main does not count as recovered.
	badChain, badKey := mockCert(t, "evil.example.com")
	resp <- secretResp(t, "web", "v1", badChain, badKey)
	expectAck("", true)
	if len(cert.UpdateChan) != 0 {
		t.Fatal("rejected cert was queued")
	}
	select {
	case <-received:
		t.Fatal("a rejected cert signalled that the server is back")
	default:
	}

	goodChain, goodKey := mockCert(t, "web.example.com")
	resp <- secretResp(t, "web", "v2", goodChain, goodKey)
	if d := <-cert.UpdateChan; string(d.Fullchain) != string(goodChain) {
		t.Fatal("accepted cert not queued")
	}
	expectAck("v2", false)
	select {
	case <-received:
	case <-time.After(2 * time.Second):
		t.Fatal("an accepted cert did not signal that the server is back")
	}

	// A later bad cert NACKs with the version still in use.
	resp <- secretResp(t, "web", "v3", badChain, badKey)
	expectAck("v2", true)
	if receivedClosed() {
		t.Fatal("a rejected cert signalled again")
	}
}

// fakeAckStream records what sendAcks sends, failing with fail if set.
type fakeAckStream struct {
	sent chan *discoveryv3.DiscoveryRequest
	fail error
}

func (f *fakeAckStream) Send(r *discoveryv3.DiscoveryRequest) error {
	if f.fail != nil {
		return f.fail
	}
	f.sent <- r
	return nil
}

// Received waits for the ACK to be sent: an ACK the stream failed to send
// does not end a failover.
func TestSendAcksSignalsOnlyAfterSuccessfulSend(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	c := &CertDXgRPCClient{}
	received := make(chan struct{})
	c.Received.Store(&received)

	ack := make(chan *discoveryv3.DiscoveryRequest, 1)
	errChan := make(chan error, 1)
	done := make(chan struct{})
	go func() {
		defer close(done)
		c.sendAcks(ctx, &fakeAckStream{fail: errors.New("connection reset")}, ack, errChan)
	}()
	ack <- &discoveryv3.DiscoveryRequest{TypeUrl: typeUrl, VersionInfo: "v1"}
	select {
	case err := <-errChan:
		if !strings.Contains(err.Error(), "connection reset") {
			t.Fatalf("err = %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("send failure not reported")
	}
	<-done
	select {
	case <-received:
		t.Fatal("an ACK that was never sent signalled that the server is back")
	default:
	}
}
