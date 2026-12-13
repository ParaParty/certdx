package client

import (
	"context"
	"fmt"
	"sync/atomic"
	"time"

	"pkg.para.party/certdx/pkg/domain"

	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	tlsv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/transport_sockets/tls/v3"
	discoveryv3 "github.com/envoyproxy/go-control-plane/envoy/service/discovery/v3"
	secretv3 "github.com/envoyproxy/go-control-plane/envoy/service/secret/v3"
	rpcstatus "google.golang.org/genproto/googleapis/rpc/status"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/keepalive"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/anypb"
	"google.golang.org/protobuf/types/known/structpb"
	"pkg.para.party/certdx/pkg/config"
	"pkg.para.party/certdx/pkg/logging"
	"pkg.para.party/certdx/pkg/mtls"
)

const typeUrl = "type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.Secret"
const domainKey = "domains"

type respData struct {
	Version string
	Secret  *tlsv3.Secret
}

type CertDXgRPCClient struct {
	tlsCred credentials.TransportCredentials
	server  *config.ClientGRPCServer
	certs   map[domain.Key]*watchingCert

	Running atomic.Bool
	cancel  atomic.Pointer[context.CancelFunc]

	// Received is closed each time a cert from this server passes
	// verification and its ACK is sent, and replaced atomically with a
	// fresh chan, so the fallback goroutine can wait for "main serves
	// good certs again" without locking. A server sending only bad certs
	// never closes it. Each closer swaps first, so every chan is closed
	// exactly once.
	Received atomic.Pointer[chan struct{}]

	// verify checks a cert before it is queued and acknowledged; nil
	// leaves the check to watchUpdate.
	verify func(*watchingCert, certData) error
}

func MakeCertDXgRPCClient(server *config.ClientGRPCServer, certs map[domain.Key]*watchingCert) (*CertDXgRPCClient, error) {
	cfg, err := mtls.LoadClient(server.PEM)
	if err != nil {
		return nil, fmt.Errorf("load mtls bundle: %w", err)
	}
	c := &CertDXgRPCClient{
		tlsCred: credentials.NewTLS(cfg),
		server:  server,
		certs:   certs,
	}
	received := make(chan struct{})
	c.Received.Store(&received)
	c.Running.Store(false)
	return c, nil
}

func sendStreamErr(ctx context.Context, errChan chan<- error, err error) {
	select {
	case errChan <- err:
	case <-ctx.Done():
	}
}

func (c *CertDXgRPCClient) Stream(ctx context.Context) error {
	streamCtx, cancel := context.WithCancel(ctx)
	c.cancel.Store(&cancel)
	defer func() {
		cancel()
		c.cancel.Store(nil)
	}()

	conn, err := grpc.NewClient(c.server.Server,
		grpc.WithTransportCredentials(c.tlsCred),
		grpc.WithKeepaliveParams(keepalive.ClientParameters{
			Time:    30 * time.Second,
			Timeout: 25 * time.Second,
		}),
	)
	if err != nil {
		return fmt.Errorf("new grpc client failed: %w", err)
	}
	defer conn.Close()

	// Running flips to true only after the ClientConn was constructed,
	// so a caller observing Running=true sees a usable conn handle.
	// (grpc.NewClient does no network I/O, so we don't claim the wire
	// is up — only that conn isn't nil.)
	c.Running.Store(true)
	defer c.Running.Store(false)

	client := secretv3.NewSecretDiscoveryServiceClient(conn)
	stream, err := client.StreamSecrets(streamCtx)
	if err != nil {
		return fmt.Errorf("stream secrets failed: %w", err)
	}

	dispatch := map[string]chan respData{}
	ack := make(chan *discoveryv3.DiscoveryRequest)
	errChan := make(chan error, 1)

	for _, cert := range c.certs {
		dispatch[cert.Config.Name] = make(chan respData)
		go c.handleCert(streamCtx, cert, dispatch[cert.Config.Name], ack, errChan)
	}

	go func() {
		// goroutine for receiving
		for {
			select {
			case <-streamCtx.Done():
				logging.Debug("Receiving goroutine stopped due to ctx done: %s", streamCtx.Err())
				return
			default:
			}

			resp, err := stream.Recv()
			if err != nil {
				sendStreamErr(streamCtx, errChan, fmt.Errorf("failed receiving request: %w", err))
				return
			}
			if len(resp.Resources) == 0 {
				sendStreamErr(streamCtx, errChan, fmt.Errorf("SDS response has no resources"))
				return
			}
			secretResp := &tlsv3.Secret{}
			err = anypb.UnmarshalTo(resp.Resources[0], secretResp, proto.UnmarshalOptions{})
			if err != nil {
				sendStreamErr(streamCtx, errChan, fmt.Errorf("can not unmarshal message from srv: %w", err))
				return
			}

			respChan, ok := dispatch[secretResp.Name]
			if !ok {
				sendStreamErr(streamCtx, errChan, fmt.Errorf("unexpected cert: %s", secretResp.Name))
				return
			}

			select {
			case respChan <- respData{
				Version: resp.VersionInfo,
				Secret:  secretResp,
			}:
			case <-streamCtx.Done():
			}
		}
	}()

	go func() {
		// goroutine for sending
		domainSets := map[string]interface{}{}
		resourceNames := []string{}
		for _, cert := range c.certs {
			_domainSet := []interface{}{}
			for _, domain := range cert.Config.Domains {
				_domainSet = append(_domainSet, domain)
			}
			domainSets[cert.Config.Name] = _domainSet
			resourceNames = append(resourceNames, cert.Config.Name)
		}

		metaDataStruct, err := structpb.NewStruct(map[string]interface{}{
			domainKey: domainSets,
		})
		if err != nil {
			sendStreamErr(streamCtx, errChan, fmt.Errorf("failed constructing meta data struct: %w", err))
			return
		}

		packReq := &discoveryv3.DiscoveryRequest{
			TypeUrl:       typeUrl,
			ResourceNames: resourceNames,
			Node: &corev3.Node{
				Metadata: metaDataStruct,
			},
		}

		err = stream.Send(packReq)
		if err != nil {
			sendStreamErr(streamCtx, errChan, fmt.Errorf("failed sending request: %w", err))
			return
		}

		c.sendAcks(streamCtx, stream, ack, errChan)
	}()

	select {
	case <-streamCtx.Done():
		logging.Debug("Stream end due to ctx Done: %s", streamCtx.Err())
		return streamCtx.Err()
	case err := <-errChan:
		if status.Code(err) == codes.Canceled {
			logging.Info("Stream cancelled by server: %s", err)
		} else {
			logging.Error("Stream end due to errored: %s", err)
		}
		return err
	}
}

// ackSender is the part of the SDS stream sendAcks uses.
type ackSender interface {
	Send(*discoveryv3.DiscoveryRequest) error
}

// sendAcks sends the ACKs and NACKs handleCert produces until ctx ends or
// a send fails. Only once an ACK (no ErrorDetail) has been sent does it
// close Received: the server is serving good certs again. A NACK, or an
// ACK that failed to send, never ends a failover.
func (c *CertDXgRPCClient) sendAcks(ctx context.Context, stream ackSender,
	ack <-chan *discoveryv3.DiscoveryRequest, errChan chan<- error) {
	for {
		select {
		case a := <-ack:
			if err := stream.Send(a); err != nil {
				// a failed in sending should make the context fail as well.
				sendStreamErr(ctx, errChan, fmt.Errorf("failed sending ack: %w", err))
				return
			}
			if a.ErrorDetail == nil {
				newReceived := make(chan struct{})
				close(*c.Received.Swap(&newReceived))
			}
		case <-ctx.Done():
			logging.Debug("Message sender stopped due to ctx done: %s", ctx.Err())
			return
		}
	}
}

func (c *CertDXgRPCClient) handleCert(ctx context.Context, cert *watchingCert,
	resp chan respData, ack chan *discoveryv3.DiscoveryRequest, errChan chan error) {

	// The last version this stream accepted; a NACK names it, as xDS
	// asks, and the client keeps serving that cert.
	accepted := ""
	for {
		select {
		case _respData := <-resp:
			tlsCert := _respData.Secret.GetTlsCertificate()
			if tlsCert == nil {
				sendStreamErr(ctx, errChan, fmt.Errorf("SDS response for %s carries no TLS certificate", cert.Config.Name))
				return
			}
			data := certData{
				Domains:   cert.Config.Domains,
				Fullchain: tlsCert.GetCertificateChain().GetInlineBytes(),
				Key:       tlsCert.GetPrivateKey().GetInlineBytes(),
			}

			if c.verify != nil {
				if err := c.verify(cert, data); err != nil {
					logging.Error("Rejecting cert %s version %s from %s: %s", cert.Config.Name, _respData.Version, c.server.Server, err)
					select {
					case ack <- &discoveryv3.DiscoveryRequest{
						TypeUrl:       typeUrl,
						VersionInfo:   accepted,
						ResourceNames: []string{cert.Config.Name},
						ErrorDetail: &rpcstatus.Status{
							Code:    int32(codes.InvalidArgument),
							Message: err.Error(),
						},
					}:
					case <-ctx.Done():
						return
					}
					continue
				}
			}

			select {
			case cert.UpdateChan <- data:
			case <-ctx.Done():
				return
			}

			select {
			case ack <- &discoveryv3.DiscoveryRequest{
				TypeUrl:       typeUrl,
				VersionInfo:   _respData.Version,
				ResourceNames: []string{cert.Config.Name},
			}:
			case <-ctx.Done():
				return
			}
			// Received fires in sendAcks once this ACK is on the wire.
			accepted = _respData.Version
		case <-ctx.Done():
			logging.Debug("handler stopped due to ctx done: %s", ctx.Err())
			return
		}
	}
}

func (c *CertDXgRPCClient) Kill() {
	if cancel := c.cancel.Load(); cancel != nil {
		(*cancel)()
	}
}
