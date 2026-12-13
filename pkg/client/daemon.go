// Package client implements the consumer side of certdx: the standalone
// daemon, the in-process Caddy plugin, and the one-shot Tencent Cloud /
// Kubernetes updaters all build on the types declared here.
//
// File layout:
//
//   - daemon.go        — daemon lifecycle, config loading, watcher
//     registration, and the cert-change fan-out.
//   - http_poller.go   — HTTP-mode polling loop.
//   - grpc_streamer.go — gRPC SDS failover state machine.
//   - http.go / sds.go / mtls.go / handler.go — protocol clients and
//     the on-disk write/reload handler.
package client

import (
	"bytes"
	"context"
	"crypto/tls"
	"fmt"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"pkg.para.party/certdx/pkg/certverify"
	"pkg.para.party/certdx/pkg/cli"
	"pkg.para.party/certdx/pkg/config"
	"pkg.para.party/certdx/pkg/domain"
	"pkg.para.party/certdx/pkg/logging"
	"pkg.para.party/certdx/pkg/paths"
)

// CertDXClientDaemon is the long-lived coordinator on the client side.
// Construct it with MakeCertDXClientDaemon, load configuration with
// LoadConfigurationAndValidate, finalise with ClientInit, then drive
// it with HttpMain or GRPCMain depending on the configured mode. Stop
// signals graceful shutdown via the daemon's root context.
type CertDXClientDaemon struct {
	Config    *config.ClientConfig
	ClientOpt []CertDXHttpClientOption

	certs map[domain.Key]*watchingCert
	wg    sync.WaitGroup
	once  *onceRun

	// rootCtx is the lifecycle parent for every daemon subgoroutine
	// (watchers, pollers, the gRPC failover state machine). Stop cancels
	// it exactly once via stopOnce. There is no separate stop chan —
	// context cancellation is the single signal.
	rootCtx    context.Context
	rootCancel context.CancelFunc
	stopOnce   sync.Once
}

// certData is an immutable snapshot of one cert's current material plus
// its domain set. Distributed to per-cert handlers via watchUpdate.
type certData struct {
	Domains        []string
	Fullchain, Key []byte
	parsed         *tls.Certificate // nil until a pair passing verifyCertData is stored

	// renewTimeLeft is the server's renewal margin, when it sent one
	// (HTTP mode); a cert closer to expiry than this is logged.
	renewTimeLeft time.Duration
}

// verifyCertData checks material received or loaded for c before it is
// used (security audit V3): see certverify.Received. Expiry within the
// server's renewal margin is only logged.
func (r *CertDXClientDaemon) verifyCertData(c *watchingCert, d certData) error {
	leaf, err := certverify.Received(d.Fullchain, d.Key, c.Config.Domains, r.Config.Common.Roots, time.Now())
	if err != nil {
		return err
	}
	if left := time.Until(leaf.NotAfter); d.renewTimeLeft > 0 && left < d.renewTimeLeft {
		logging.Warn("Cert %v expires in %s, within the server's renewal margin %s", c.Config.Domains, left.Round(time.Second), d.renewTimeLeft)
	}
	return nil
}

// watchingCert holds the per-certificate state that survives across
// individual fetch attempts: the current snapshot, the channel that
// poll/stream loops feed updates into, the registered handlers, and
// the canonical config.
type watchingCert struct {
	Data           atomic.Pointer[certData]
	Config         config.ClientCertificate
	UpdateHandlers []CertificateUpdateHandler
	Runners        []*actionRunner
	UpdateChan     chan certData
	onceFetch      sync.Once
}

// CertificateUpdateHandler is invoked whenever a watched cert receives
// fresh material. Handlers are expected to be quick; long-running work
// should be dispatched elsewhere.
type CertificateUpdateHandler func(fullchain, key []byte, c *config.ClientCertificate)

// WatchingCertsOption customises an AddCertToWatchOpt registration.
type WatchingCertsOption func(*watchingCert)

// WithCertificateHandlerOption registers an additional handler invoked
// when the certificate's fullchain or key change.
func WithCertificateHandlerOption(handler CertificateUpdateHandler) WatchingCertsOption {
	return func(wc *watchingCert) {
		wc.UpdateHandlers = append(wc.UpdateHandlers, handler)
	}
}

// watchUpdate consumes UpdateChan for a single watchingCert and fans
// changes out to every registered handler. It exits when the daemon's
// rootCtx is done. Callers must Add(1) on the wait group BEFORE
// spawning watchUpdate; the parent goroutine could otherwise race a
// concurrent Wait and miss the worker.
func (r *CertDXClientDaemon) watchUpdate(c *watchingCert) {
	defer r.wg.Done()
	for {
		select {
		case <-r.rootCtx.Done():
			return
		case newCert := <-c.UpdateChan:
			logging.Info("Received cert %v", newCert.Domains)
			// The gRPC client verifies before acknowledging; this also
			// covers HTTP, Caddy and anything else feeding UpdateChan.
			err := r.verifyCertData(c, newCert)
			var parsed tls.Certificate
			if err == nil {
				parsed, err = tls.X509KeyPair(newCert.Fullchain, newCert.Key)
			}
			if err != nil {
				logging.Error("Dropping invalid cert %v: %s", newCert.Domains, err)
				if r.once != nil {
					c.onceFetch.Do(func() { r.once.fetchFinished(c, fmt.Errorf("invalid certificate or key: %w", err)) })
				}
				continue
			}
			newCert.parsed = &parsed
			if r.once != nil {
				c.onceFetch.Do(func() {
					r.once.fetchFinished(c, nil)
					r.wg.Add(1)
					go func() {
						defer r.wg.Done()
						r.once.actionsFinished(r.deliverOnce(c, newCert))
					}()
				})
				continue
			}
			// parsed == nil: the current bytes were never accepted (say,
			// loaded at startup while the clock was off), so the same bytes
			// passing now are a change too.
			currentCert := c.Data.Load()
			if currentCert.parsed == nil || !bytes.Equal(currentCert.Fullchain, newCert.Fullchain) || !bytes.Equal(currentCert.Key, newCert.Key) {
				logging.Notice("Notify cert %v changed", newCert.Domains)
				c.Data.Swap(&newCert)
				for _, handleFunc := range c.UpdateHandlers {
					handleFunc(newCert.Fullchain, newCert.Key, &c.Config)
				}
				for _, runner := range c.Runners {
					runner.notify(newCert)
				}
			}
		}
	}
}

// MakeCertDXClientDaemon constructs a daemon with default config and a
// fresh root context.
func MakeCertDXClientDaemon() *CertDXClientDaemon {
	rootCtx, rootCancel := context.WithCancel(context.Background())
	ret := &CertDXClientDaemon{
		Config:     &config.ClientConfig{},
		ClientOpt:  make([]CertDXHttpClientOption, 0),
		certs:      make(map[domain.Key]*watchingCert),
		rootCtx:    rootCtx,
		rootCancel: rootCancel,
	}
	ret.Config.SetDefault()
	return ret
}

// loadSavedCert reads any previously-persisted cert/key for this
// certificate off disk so the daemon can serve stale-but-valid
// material until the first fresh fetch lands. Certificates without a
// file update action have nothing on disk to read back.
func (r *CertDXClientDaemon) loadSavedCert(c *config.ClientCertificate) (fullchan, key []byte, err error) {
	fileAction, ok := c.FileAction()
	if !ok {
		return nil, nil, os.ErrNotExist
	}

	fullchanPath, keyPath, err := fileAction.GetFullChainAndKeyPath(c.Name)
	if err != nil {
		return nil, nil, err
	}
	if paths.FileExists(fullchanPath) && paths.FileExists(keyPath) {
		fullchan, err = os.ReadFile(fullchanPath)
		if err != nil {
			return
		}

		key, err = os.ReadFile(keyPath)
		if err != nil {
			return
		}
	} else {
		err = os.ErrNotExist
	}
	return
}

// ClientInit prepares one watchingCert per Certificate entry, builds its
// update actions and seeds it with any cert previously written to disk.
// Watcher goroutines are not launched until HttpMain or GRPCMain runs
// (they own rootCtx).
func (r *CertDXClientDaemon) ClientInit() error {
	for _, c := range r.Config.Certificates {
		actions, err := buildActions(&c, r.Config)
		if err != nil {
			return err
		}

		cert := &watchingCert{
			Config:         c,
			UpdateHandlers: []CertificateUpdateHandler{},
			UpdateChan:     make(chan certData, 1),
		}
		for _, action := range actions {
			cert.Runners = append(cert.Runners, makeActionRunner(action, &cert.Config, r.Config.Common.RetryCount))
		}

		cd := certData{
			Domains: c.Domains,
		}
		if fullchan, key, err := r.loadSavedCert(&cert.Config); err == nil {
			// Kept for change detection even when unusable, so the next
			// good cert is written and reloaded; served only if it passes.
			cd.Fullchain, cd.Key = fullchan, key
			if err := r.verifyCertData(cert, cd); err != nil {
				logging.Warn("Not serving saved cert %s until a new one arrives: %s", c.Name, err)
			} else if parsed, err := tls.X509KeyPair(fullchan, key); err == nil {
				cd.parsed = &parsed
			}
		}
		cert.Data.Store(&cd)

		r.certs[domain.AsKey(c.Domains)] = cert
	}

	return nil
}

// AddCertToWatchOpt registers an additional cert + handler set to be watched.
// Registrations for the same domain set share one watcher and accumulate their
// options. Must be called before HttpMain / GRPCMain runs; the watcher goroutine
// is launched there with rootCtx.
func (r *CertDXClientDaemon) AddCertToWatchOpt(name string, domains []string, options []WatchingCertsOption) error {
	key := domain.AsKey(domains)
	if cert, exists := r.certs[key]; exists {
		for _, option := range options {
			option(cert)
		}
		return nil
	}

	cd := certData{
		Domains: domains,
	}

	cert := &watchingCert{
		Config:         config.ClientCertificate{Name: name, Domains: domains},
		UpdateHandlers: []CertificateUpdateHandler{},
		UpdateChan:     make(chan certData, 1),
	}
	for _, it := range options {
		it(cert)
	}

	cert.Data.Store(&cd)

	r.certs[key] = cert

	return nil
}

// AddCertToWatch is the no-options form of AddCertToWatchOpt.
func (r *CertDXClientDaemon) AddCertToWatch(name string, domains []string) error {
	return r.AddCertToWatchOpt(name, domains, []WatchingCertsOption{})
}

// startWatchers launches one watchUpdate goroutine per registered cert.
// Continuous mode also starts an action runner for each update action.
// All exit when the daemon's rootCtx fires.
func (r *CertDXClientDaemon) startWatchers() {
	for _, c := range r.certs {
		r.wg.Add(1)
		go r.watchUpdate(c)

		if r.once == nil {
			for _, runner := range c.Runners {
				r.wg.Add(1)
				go func() {
					defer r.wg.Done()
					runner.run(r.rootCtx)
				}()
			}
		}
	}
}

// LoadConfigurationAndValidateOpt parses the TOML file at path into the
// daemon's config, resolves its update actions and runs Validate with
// the supplied options.
func (r *CertDXClientDaemon) LoadConfigurationAndValidateOpt(path string, options []config.ValidatingOption) error {
	md, err := cli.LoadTOMLMeta(path, r.Config)
	if err != nil {
		return err
	}
	if err := r.Config.DecodeActions(md); err != nil {
		return err
	}
	return r.Config.Validate(options)
}

// LoadConfigurationAndValidate is the no-options form of
// LoadConfigurationAndValidateOpt.
func (r *CertDXClientDaemon) LoadConfigurationAndValidate(path string) error {
	return r.LoadConfigurationAndValidateOpt(path, []config.ValidatingOption{})
}

// Stop signals every daemon goroutine to wind down. Idempotent and safe
// to call from any caller.
func (r *CertDXClientDaemon) Stop() {
	r.stopOnce.Do(r.rootCancel)
}

// GetCertificate returns the cached TLS cert for the given domain key.
// Used by the Caddy plugin's get_certificate hook.
func (r *CertDXClientDaemon) GetCertificate(ctx context.Context, certHash domain.Key) (*tls.Certificate, error) {
	if cert, exists := r.certs[certHash]; exists {
		if parsed := cert.Data.Load().parsed; parsed != nil {
			return parsed, nil
		}
	}
	return nil, fmt.Errorf("no certificate found")
}
