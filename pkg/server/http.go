package server

import (
	"context"
	"crypto/subtle"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"pkg.para.party/certdx/pkg/api"
	"pkg.para.party/certdx/pkg/config"
	"pkg.para.party/certdx/pkg/domain"
	"pkg.para.party/certdx/pkg/logging"
	"pkg.para.party/certdx/pkg/mtls"
)

// httpShutdownTimeout caps how long graceful shutdown of the HTTP API
// waits for in-flight requests to drain before forcing a close.
const httpShutdownTimeout = 30 * time.Second

// httpCertWaitTimeout caps how long a request waits for another subscriber's
// in-flight issuance before answering 503. Long enough for a slow DNS-01
// propagation (dnsTimeout = "120s" plus validation), and below the client's
// request timeout so the client sees the 503.
const httpCertWaitTimeout = 3 * time.Minute

var errCertNotReady = errors.New("certificate not issued yet")
var errBadRequest = errors.New("bad request")

// maxCertReqBodySize bounds the JSON body of a cert request.
const maxCertReqBodySize = 64 << 10

// newAPIServer builds an HTTP API server. There is no WriteTimeout: a request
// may wait on a synchronous ACME issuance.
func (s *CertDXServer) newAPIServer(handler http.Handler, tlsConfig *tls.Config) *http.Server {
	return &http.Server{
		Addr:              s.Config.HttpServer.Listen,
		Handler:           handler,
		TLSConfig:         tlsConfig,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		IdleTimeout:       120 * time.Second,
		ErrorLog:          logging.ErrorLogger(),
	}
}

func (s *CertDXServer) apiHandler(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == s.Config.HttpServer.APIPath {
		switch r.Method {
		case "POST":
			logstr := fmt.Sprintf("Http received cert request from: %s", r.RemoteAddr)
			if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
				logstr = fmt.Sprintf("%s, xff: %s", logstr, xff)
			}
			logging.Info("%s", logstr)

			s.handleCertReq(&w, r)
			return
		default:
		}
	}
	http.Error(w, "", http.StatusNotFound)
}

func (s *CertDXServer) apiWithTokenHandler(w http.ResponseWriter, r *http.Request) {
	if s.checkAuthorizationToken(r) {
		s.apiHandler(w, r)
	} else {
		http.Error(w, "", http.StatusNotFound)
	}
}

func (s *CertDXServer) checkAuthorizationToken(r *http.Request) bool {
	if s.Config.HttpServer.Token == "" {
		return true
	}

	auth := r.Header.Get("Authorization")
	if auth != "" && strings.HasPrefix(auth, "Token ") {
		token := strings.TrimPrefix(auth, "Token ")
		if subtle.ConstantTimeCompare([]byte(token), []byte(s.Config.HttpServer.Token)) == 1 {
			return true
		}
	}

	xff := r.Header.Get("X-Forwarded-For")
	logging.Warn("Not authorized request from: %s, xff: %s", r.RemoteAddr, xff)
	return false
}

func (s *CertDXServer) handleCertReq(w *http.ResponseWriter, r *http.Request) {
	var req api.HttpCertReq
	var resp []byte
	var cachedCert *certEntry
	var cert CertT
	var seen uint64

	r.Body = http.MaxBytesReader(*w, r.Body, maxCertReqBodySize)
	err := json.NewDecoder(r.Body).Decode(&req)
	if err != nil {
		if err == io.EOF {
			err = fmt.Errorf("no body")
		}
		err = fmt.Errorf("%w: %w", errBadRequest, err)
		goto ERR
	}

	if err = domain.ValidateNames(req.Domains); err != nil {
		err = fmt.Errorf("%w: %w", errBadRequest, err)
		goto ERR
	}

	if !domain.AllAllowed(s.Config.ACME.AllowedDomains, req.Domains) {
		// Wrap the sentinel so the response handler below can branch on
		// errors.Is — same pattern as the SDS path, instead of two
		// separate "domains not allowed" code sites.
		err = fmt.Errorf("domains %v: %w", req.Domains, domain.ErrNotAllowed)
		goto ERR
	}

	cachedCert, err = s.admitOne(req.Domains)
	if err != nil {
		goto ERR
	}

	cert, seen = cachedCert.Snapshot()
	if !cert.IsValid() {
		if s.isSubscribing(cachedCert) {
			// The renewer owns issuance. Serve a held cert at once; wait only
			// when there is none and an order may be in flight.
			if len(cert.FullChain) == 0 {
				if err = cachedCert.backoffErr(); err != nil {
					goto ERR
				}
				waitCtx, cancel := context.WithTimeout(r.Context(), httpCertWaitTimeout)
				cachedCert.WaitForUpdate(waitCtx, seen)
				cancel()
			}
		} else if _, err = s.renewForRequest(r, cachedCert); err != nil {
			goto ERR
		}
		cert = cachedCert.Cert()
	}

	// An expired-but-present cert is still served; empty material would
	// overwrite the client's working cert.
	if len(cert.FullChain) == 0 || len(cert.Key) == 0 {
		err = errCertNotReady
		goto ERR
	}

	resp, err = json.Marshal(&api.HttpCertResp{
		RenewTimeLeft: s.Config.ACME.RenewTimeLeftDuration,
		FullChain:     cert.FullChain,
		Key:           cert.Key,
	})
	if err != nil {
		goto ERR
	}

	(*w).Header().Set("Content-Type", "application/json")
	(*w).Write(resp)
	logging.Info("Http sent cert: %v to: %s", cachedCert.domains, r.RemoteAddr)
	return

ERR:
	if errors.Is(err, domain.ErrNotAllowed) {
		logging.Warn("Requested domains not allowed: %v", req.Domains)
		(*w).Header().Set("Content-Type", "application/json")
		(*w).Write([]byte(`{ "err": "Domains not allowed" }`))
		return
	}
	if errors.Is(err, ErrNoDomains) || errors.Is(err, errBadRequest) {
		logging.Warn("Bad http cert request from %s: %s", r.RemoteAddr, err)
		http.Error(*w, "", http.StatusBadRequest)
		return
	}
	if errors.Is(err, errPackBudget) {
		logging.Warn("Refused new cert pack %v for %s: %s", req.Domains, r.RemoteAddr, err)
		http.Error(*w, "", http.StatusTooManyRequests)
		return
	}
	if errors.Is(err, errCertNotReady) || errors.Is(err, errRenewBackoff) {
		logging.Warn("No cert for %v available for %s: %s", cachedCert.domains, r.RemoteAddr, err)
		http.Error(*w, "", http.StatusServiceUnavailable)
		return
	}
	logging.Error("Handle http cert request failed: %s", err)
	http.Error(*w, "", http.StatusInternalServerError)
}

// renewForRequest renews on behalf of an HTTP request, which stops
// waiting for an order permit when the client goes away or the server stops.
func (s *CertDXServer) renewForRequest(r *http.Request, c *certEntry) (bool, error) {
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	defer context.AfterFunc(s.rootCtx, cancel)()
	return s.renew(ctx, c)
}

// runHTTPServer starts a graceful-shutdown watcher tied to ctx and then
// blocks on listen() until either the listener exits on its own or ctx
// fires. On ctx fire, server.Shutdown is called with httpShutdownTimeout
// using a fresh context.Background — caller's ctx is already done by
// then, but in-flight requests still get the grace period to drain.
func runHTTPServer(ctx context.Context, server *http.Server, listen func() error) error {
	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), httpShutdownTimeout)
		defer cancel()
		_ = server.Shutdown(shutdownCtx)
	}()

	if err := listen(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

// serveHttps runs the token-auth HTTPS API. On every cert update the
// listener is shut down and re-bound with the fresh certificate, so the
// active TLS keypair always matches the latest snapshot. The per-
// iteration sub-ctx fires on either rootCtx or a fresh cert; runHTTPServer
// drives the listener and the graceful shutdown for that iteration.
func (s *CertDXServer) serveHttps(handler http.Handler) error {
	entry, err := s.certCache.get(s.Config.HttpServer.Names)
	if err != nil {
		return fmt.Errorf("HTTPS listener certificate: %w", err)
	}
	s.subscribe(entry)
	defer s.release(entry)

	cert, seen := entry.Snapshot()
	for !cert.IsValid() {
		seen = entry.WaitForUpdate(s.rootCtx, seen)
		if s.rootCtx.Err() != nil {
			return nil
		}
		cert, _ = entry.Snapshot()
	}

	for s.rootCtx.Err() == nil {
		certificate, err := tls.X509KeyPair(cert.FullChain, cert.Key)
		if err != nil {
			return fmt.Errorf("load HTTPS certificate: %w", err)
		}

		server := s.newAPIServer(handler, &tls.Config{
			MinVersion:   tls.VersionTLS12,
			Certificates: []tls.Certificate{certificate},
		})

		// iterCtx fires on either rootCtx or a fresh cert. WaitForUpdate
		// runs in a goroutine that calls cancel() on update; cancel is
		// also fired on iteration exit so the goroutine never leaks.
		iterCtx, cancel := context.WithCancel(s.rootCtx)
		go func() {
			seen = entry.WaitForUpdate(iterCtx, seen)
			cancel()
		}()

		logging.Info("Https server started")
		err = runHTTPServer(iterCtx, server, func() error {
			return server.ListenAndServeTLS("", "")
		})
		cancel()
		logging.Info("Https server stopped")

		if err != nil {
			return err
		}
		cert, _ = entry.Snapshot()
	}
	return nil
}

// serveHttp runs the plain (unencrypted) token-auth HTTP API. Used only
// when token auth is enabled and Secure is false.
func (s *CertDXServer) serveHttp(handler http.Handler) error {
	server := s.newAPIServer(handler, nil)
	logging.Info("Http server started")
	defer logging.Info("Http server stopped")
	return runHTTPServer(s.rootCtx, server, server.ListenAndServe)
}

// serveHttpMtls runs the mTLS-authenticated HTTP API.
func (s *CertDXServer) serveHttpMtls(handler http.Handler) error {
	mtlsConfig, err := mtls.LoadServer(s.Config.MTLS.PEM)
	if err != nil {
		return err
	}

	server := s.newAPIServer(handler, mtlsConfig)
	logging.Info("Http mtls server started")
	defer logging.Info("Http mtls server stopped")
	return runHTTPServer(s.rootCtx, server, func() error {
		return server.ListenAndServeTLS("", "")
	})
}

// HttpSrv runs the HTTP API endpoint until Stop is called. Returns the
// first listener / setup error or nil on graceful shutdown.
func (s *CertDXServer) HttpSrv() error {
	logging.Info("Start listening Http at %s%s", s.Config.HttpServer.Listen, s.Config.HttpServer.APIPath)

	mux := http.NewServeMux()
	switch s.Config.HttpServer.AuthMethod {
	case config.HTTP_AUTH_TOKEN:
		if s.Config.HttpServer.Token == "" {
			logging.Warn("INSECURE: HTTP API token is empty, anyone who can reach %s can fetch certificates and private keys", s.Config.HttpServer.Listen)
		} else if !s.Config.HttpServer.Secure {
			logging.Warn("HTTP API token is sent over plain HTTP; enable secure or put the API behind TLS")
		}
		mux.HandleFunc("/", s.apiWithTokenHandler)
		if s.Config.HttpServer.Secure {
			return s.serveHttps(mux)
		}
		return s.serveHttp(mux)
	case config.HTTP_AUTH_MTLS:
		mux.HandleFunc("/", s.apiHandler)
		return s.serveHttpMtls(mux)
	default:
		return fmt.Errorf("unsupported HTTP auth method: %q", s.Config.HttpServer.AuthMethod)
	}
}
