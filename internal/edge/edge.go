// Package edge is the hub's edge listener (connectivity v2, 4.3.1; work
// package H3): one TLS listener, by default on TCP 8443, that serves the
// embedded go-iroh relay server (/relay and its latency probe /ping), the
// push channel (/v4/push) and the watch channel (/v4/watch), and the QUIC
// address discovery service (QAD, fork patch F1) on UDP 7842 with the same
// certificate. nginx on 443 is not involved (D3).
//
// The relay admits an endpoint only when the hub's admission table admits
// it (Config.Admitted, decided in process, D3a), after the relay handshake
// has authenticated the endpoint key; the hub ends the live session of an
// endpoint that stops being admitted with Edge.Disconnect (F8). The relay
// binds client signatures to the relay URL (protocol v3), limits each
// client's sending rate, the number of clients, unsolicited traffic and the
// traffic toward each destination (F8, SR-15).
//
// Nothing here logs a request, an endpoint ID or a client address: the HTTP
// server's error log is discarded, and the counters are numbers only.
package edge

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/tmc/go-iroh/key"
	"github.com/tmc/go-iroh/netaddr"
	"github.com/tmc/go-iroh/qad"
	"github.com/tmc/go-iroh/relay"
	"github.com/tmc/go-iroh/relayserver"

	"github.com/ANetResearch/ANetHub/internal/wire3"
)

// Defaults of 4.3.1 and of the inbound cap chosen by work package H3
// (docs/RELAY.md, "Traffic controls").
const (
	// DefaultListen is the production address of the edge listener.
	DefaultListen = ":8443"
	// DefaultQADListen is the production address of the QAD service.
	DefaultQADListen = ":7842"
	// DefaultCertFile and DefaultKeyFile are where the deploy hook copies
	// the hub's certificate (9.3).
	DefaultCertFile = "/etc/anet-hub/tls/fullchain.pem"
	DefaultKeyFile  = "/etc/anet-hub/tls/privkey.pem"
	// DefaultClientRate is the bytes per second the relay reads from one
	// client (--relay-client-rate, R4: about 33.5 Mbit/s).
	DefaultClientRate = 4 << 20
	// DefaultMaxClients is the relay clients past which new ones are
	// refused with 503 (--relay-max-clients).
	DefaultMaxClients = 20_000
	// DefaultInboundRate is the bytes per second the relay forwards to
	// one destination over all its sources (--relay-inbound-rate, F8). It
	// is four times DefaultClientRate: one or two senders at their full
	// client rate never reach it, so the cap drops nothing of an ordinary
	// transfer, while a flood from many admitted sources toward one node
	// stays bounded (SR-15). docs/RELAY.md records the measurement.
	DefaultInboundRate = 4 * DefaultClientRate
	// DefaultCertReload is how often the certificate files are read again
	// besides on SIGHUP (4.3.1: every 12 hours).
	DefaultCertReload = 12 * time.Hour
	// readHeaderTimeout bounds the TLS handshake and the headers of a
	// request, as on the API listener (SSR-H16).
	readHeaderTimeout = 10 * time.Second
	// idleTimeout closes a keep-alive connection that sends no request for
	// this long (review M-2); an upgraded connection is not affected.
	idleTimeout = 30 * time.Second
	// maxHeaderBytes bounds the request headers; the edge's requests are
	// WebSocket upgrades and probes.
	maxHeaderBytes = 64 << 10
)

// Config configures an Edge.
type Config struct {
	// Listen is the TCP address of the TLS listener; QADListen the UDP
	// address of QAD, empty for none.
	Listen, QADListen string
	// Certs is the hub's certificate.
	Certs *Certs
	// RelayURL is this hub's relay URL as the roster states it
	// (--relay-url); protocol v3 binds every client signature to it.
	RelayURL string
	// ClientRate, MaxClients and InboundRate are the relay limits; zero
	// takes the defaults above, a negative InboundRate disables the cap.
	ClientRate  int64
	MaxClients  int
	InboundRate int64
	// UnsolicitedLimit and UnsolicitedWindow override the F8 limit of
	// unsolicited traffic (tests); zero keeps the default of 32 datagrams
	// per 10 seconds.
	UnsolicitedLimit  int
	UnsolicitedWindow time.Duration
	// AdmittedUntil is the hub's access decision for an authenticated
	// endpoint with the time the admission ends
	// (aghub.Server.PeerAdmittedUntil). The relay enforces that end at each
	// frame: once it has passed, the next datagram the endpoint sends or
	// that is addressed to it makes the relay ask again, and a refusal drops
	// it and ends the session (fork relayserver.WithAccessExpiry). Admitted
	// is the decision without an end (tests); one of the two is required,
	// and AdmittedUntil takes precedence.
	AdmittedUntil func(endpoint []byte) (time.Time, bool)
	Admitted      func(endpoint []byte) bool
	// Push and Watch are the channel handlers (aghub.Server.PushHandler and
	// WatchHandler); nil leaves the route unserved (404).
	Push, Watch http.Handler
	// QADConfig adjusts the QAD bounds (tests); its GetCertificate is
	// always Certs'.
	QADConfig qad.Config
	// MaxConns bounds the edge's connections in total; zero takes the
	// process's descriptor limit less a reserve of 8,192 for the rest of
	// the hub. MaxPendingPerAddr and MaxPendingPerNet bound the
	// connections of one source address and of one IPv4 /24 or IPv6 /48
	// that are not established WebSockets; zero takes
	// DefaultMaxPendingPerAddr and DefaultMaxPendingPerNet.
	MaxConns          int
	MaxPendingPerAddr int
	MaxPendingPerNet  int
	// IdleTimeout overrides the 30 seconds after which a keep-alive
	// connection without a request is closed (tests).
	IdleTimeout time.Duration
	// RelayAuthPerAddr and RelayAuthPerNet bound the upgraded relay
	// connections not yet authenticated per source address and per IPv4
	// /24 or IPv6 /48 (zero: DefaultRelayAuthPerAddr, DefaultRelayAuthPerNet);
	// RelayAuthTimeout overrides the 10 seconds after which one that has
	// not authenticated is closed (tests).
	RelayAuthPerAddr, RelayAuthPerNet int
	RelayAuthTimeout                  time.Duration
	// RelayAuthTotal bounds the unauthenticated relay connections in all,
	// shared between IPv4 /16s and IPv6 /32s (zero: DefaultRelayAuthTotal).
	RelayAuthTotal int
}

// Edge is a running edge listener.
type Edge struct {
	cfg   Config
	relay *relayserver.Server
	srv   *http.Server
	ln    net.Listener
	qad   *qad.Server
	conns *connLimiter
	done  chan struct{}

	mu      sync.Mutex
	stopped bool
}

// errNotAdmitted is the access control's refusal; the relay sends the
// client a generic denial.
var errNotAdmitted = errors.New("edge: endpoint not admitted")

// New builds the relay server of cfg. Start serves it.
func New(cfg Config) (*Edge, error) {
	if cfg.Certs == nil {
		return nil, errors.New("edge: no certificate")
	}
	if cfg.Admitted == nil && cfg.AdmittedUntil == nil {
		return nil, errors.New("edge: no access decision")
	}
	u, err := netaddr.ParseRelayURL(cfg.RelayURL)
	if err != nil {
		return nil, fmt.Errorf("edge: --relay-url: %w", err)
	}
	if _, ok := u.SignatureCanonical(); !ok {
		return nil, fmt.Errorf("edge: --relay-url %q has no canonical form for relay protocol v3", cfg.RelayURL)
	}
	if cfg.ClientRate == 0 {
		cfg.ClientRate = DefaultClientRate
	}
	if cfg.MaxClients == 0 {
		cfg.MaxClients = DefaultMaxClients
	}
	if cfg.InboundRate == 0 {
		cfg.InboundRate = DefaultInboundRate
	}
	if cfg.MaxConns <= 0 {
		cfg.MaxConns = defaultMaxConns()
	}
	if cfg.MaxPendingPerAddr <= 0 {
		cfg.MaxPendingPerAddr = DefaultMaxPendingPerAddr
	}
	if cfg.MaxPendingPerNet <= 0 {
		cfg.MaxPendingPerNet = DefaultMaxPendingPerNet
	}
	if cfg.IdleTimeout <= 0 {
		cfg.IdleTimeout = idleTimeout
	}
	if cfg.RelayAuthPerAddr <= 0 {
		cfg.RelayAuthPerAddr = DefaultRelayAuthPerAddr
	}
	if cfg.RelayAuthPerNet <= 0 {
		cfg.RelayAuthPerNet = DefaultRelayAuthPerNet
	}
	if cfg.RelayAuthTimeout <= 0 {
		cfg.RelayAuthTimeout = relayAuthTimeout
	}
	if cfg.RelayAuthTotal <= 0 {
		cfg.RelayAuthTotal = DefaultRelayAuthTotal
	}
	access := relayserver.WithAccessControl(func(ctx context.Context, id key.EndpointID) error {
		authDecided(ctx)
		b := id.Bytes()
		if cfg.Admitted(b[:]) {
			return nil
		}
		return errNotAdmitted
	})
	if cfg.AdmittedUntil != nil {
		access = relayserver.WithAccessExpiry(func(ctx context.Context, id key.EndpointID) (time.Time, error) {
			authDecided(ctx) // the handshake has authenticated id (re-check R-1)
			b := id.Bytes()
			if until, ok := cfg.AdmittedUntil(b[:]); ok {
				return until, nil
			}
			return time.Time{}, errNotAdmitted
		})
	}
	opts := []relayserver.Option{
		access,
		relayserver.WithMinProtocolVersion(relay.ProtocolV3),
		relayserver.WithRelayURLs(u),
		relayserver.WithClientRate(cfg.ClientRate),
		relayserver.WithMaxClients(cfg.MaxClients),
		relayserver.WithInboundRate(max(cfg.InboundRate, 0)),
	}
	if cfg.UnsolicitedLimit != 0 || cfg.UnsolicitedWindow != 0 {
		opts = append(opts, relayserver.WithUnsolicitedLimit(cfg.UnsolicitedLimit, cfg.UnsolicitedWindow))
	}
	e := &Edge{
		cfg: cfg, relay: relayserver.NewWithOptions(opts...), done: make(chan struct{}),
		conns: newConnLimiter(cfg.MaxConns, cfg.MaxPendingPerAddr, cfg.MaxPendingPerNet, cfg.RelayAuthPerAddr, cfg.RelayAuthPerNet, cfg.RelayAuthTotal),
	}
	if err := e.relay.SetRelayURLs(u); err != nil {
		return nil, fmt.Errorf("edge: --relay-url: %w", err)
	}
	return e, nil
}

// Handler is the edge listener's routes: /relay and /ping to the relay
// server, /v4/push and /v4/watch to the channels, and every other request
// 404 not_found in the wire-3 error body.
func (e *Edge) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.Handle("/"+relay.RelayRelativePath, e.conns.relayAuthGate(e.relay, e.cfg.RelayAuthTimeout))
	mux.Handle("/"+relay.RelayProbeRelativePath, e.relay)
	if e.cfg.Push != nil {
		mux.Handle("/v4/push", e.cfg.Push)
	}
	if e.cfg.Watch != nil {
		mux.Handle("/v4/watch", e.cfg.Watch)
	}
	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) { wire3.Refuse(w, wire3.ReasonNotFound) })
	return mux
}

// tlsConfig is the listener's TLS: the reloadable certificate, HTTP/1.1
// only (WebSocket upgrades are plain HTTP/1.1), TLS 1.2 or later.
func (e *Edge) tlsConfig() *tls.Config {
	return &tls.Config{
		GetCertificate: e.cfg.Certs.GetCertificate,
		NextProtos:     []string{"http/1.1"},
		MinVersion:     tls.VersionTLS12,
	}
}

// Start opens the TLS listener and QAD and serves them until Shutdown.
func (e *Edge) Start() error {
	ln, err := net.Listen("tcp", e.cfg.Listen)
	if err != nil {
		return fmt.Errorf("edge: listen %s: %w", e.cfg.Listen, err)
	}
	return e.Serve(ln)
}

// Serve is Start on a listener the caller opened (tests).
func (e *Edge) Serve(ln net.Listener) error {
	if e.cfg.QADListen != "" {
		qc := e.cfg.QADConfig
		qc.GetCertificate = e.cfg.Certs.GetCertificate
		q, err := qad.Listen(e.cfg.QADListen, qc)
		if err != nil {
			ln.Close()
			return fmt.Errorf("edge: QAD on %s: %w", e.cfg.QADListen, err)
		}
		e.qad = q
	}
	e.ln = ln
	srv := &http.Server{
		Handler:           e.Handler(),
		ReadHeaderTimeout: readHeaderTimeout,
		IdleTimeout:       e.cfg.IdleTimeout,
		MaxHeaderBytes:    maxHeaderBytes,
		ConnState:         e.conns.connState,
		ConnContext:       connContext,
		// HTTP/1.1 only: no HTTP/2 over TLS.
		TLSNextProto: map[string]func(*http.Server, *tls.Conn, http.Handler){},
		// No access log, and no TLS handshake or protocol error naming a
		// client address in the hub's log.
		ErrorLog: log.New(io.Discard, "", 0),
	}
	e.mu.Lock()
	e.srv = srv
	e.mu.Unlock()
	tl := tls.NewListener(&limitedListener{Listener: ln, l: e.conns}, e.tlsConfig())
	go func() {
		defer close(e.done)
		if err := srv.Serve(tl); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Printf("edge: serving the edge listener stopped: %v", err)
		}
	}()
	return nil
}

// State is the relay's state as the hub record states it (package H2's
// SetRelayState): "up" while the listener serves, "down" before Serve and
// after Shutdown.
func (e *Edge) State() string {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.srv != nil && !e.stopped {
		return "up"
	}
	return "down"
}

// Addr is the TLS listener's address; QADAddr the QAD socket's, or nil.
func (e *Edge) Addr() net.Addr { return e.ln.Addr() }

// QADAddr is the QAD socket's address, or nil without QAD.
func (e *Edge) QADAddr() net.Addr {
	if e.qad == nil {
		return nil
	}
	return e.qad.Addr()
}

// Disconnect ends every live relay session of endpoint at once (F8), and
// reports whether there was one. The hub calls it after its access decision
// stopped admitting the endpoint.
func (e *Edge) Disconnect(endpoint []byte) bool {
	id, err := key.EndpointIDFromSlice(endpoint)
	if err != nil {
		return false
	}
	return e.relay.Disconnect(id)
}

// RelayClients is the number of connected relay clients.
func (e *Edge) RelayClients() int { return e.relay.Clients() }

// RunCertReload reads the certificate files again every interval until ctx
// ends. A failed reload keeps the certificate in use and is logged.
func (e *Edge) RunCertReload(ctx context.Context, every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if err := e.cfg.Certs.Reload(); err != nil {
				log.Printf("edge: %v; the certificate in use stays", err)
			}
		}
	}
}

// Counters are the relay and QAD counters of 4.3.1 and 9.5, by name. They
// name no endpoint ID and no address.
func (e *Edge) Counters() map[string]int64 {
	r := e.relay.Snapshot()
	out := map[string]int64{
		"relay_clients":              int64(e.relay.Clients()),
		"relay_accepted":             int64(r["clients_accepted"]),
		"relay_denied":               int64(r["clients_denied"]),
		"relay_refused_full":         int64(r["clients_refused_full"]),
		"relay_disconnected":         int64(r["clients_disconnected"]),
		"relay_expired":              int64(r["clients_expired"]),
		"relay_datagrams":            int64(r["datagrams_forwarded"]),
		"relay_dropped":              int64(r["datagrams_dropped"]),
		"relay_unsolicited_dropped":  int64(r["datagrams_unsolicited_dropped"]),
		"relay_inbound_dropped":      int64(r["datagrams_inbound_dropped"]),
		"edge_conns":                 0,
		"edge_conns_pending":         0,
		"edge_refused_total":         e.conns.refusedTotal.Load(),
		"edge_refused_pending":       e.conns.refusedPending.Load(),
		"edge_relay_unauthenticated": int64(e.conns.relayAuthCount()),
		"edge_refused_relay_auth":    e.conns.refusedRelayAuth.Load(),
		"edge_relay_auth_timeouts":   e.conns.relayAuthTimeouts.Load(),
		"edge_relay_auth_evicted":    e.conns.relayAuthEvicted.Load(),
		"edge_cert_reloads":          e.cfg.Certs.reloads.Load(),
		"edge_cert_reload_failures":  e.cfg.Certs.failed.Load(),
	}
	open, pending := e.conns.counts()
	out["edge_conns"], out["edge_conns_pending"] = int64(open), int64(pending)
	if e.qad != nil {
		q := e.qad.Snapshot()
		out["qad_reports"] = int64(q["connections_accepted"])
		out["qad_refused"] = int64(q["initials_refused"])
		out["qad_retries"] = int64(q["retries_sent"])
		out["qad_evicted"] = int64(q["connections_evicted"])
		out["qad_conns"] = int64(e.qad.Conns())
	}
	return out
}

// Shutdown stops taking connections, ends the relay sessions and QAD, and
// waits for the listener's loop to return or ctx to end. The push and watch
// connections are the hub's to end (aghub.Server.ShutdownChannels), before
// this.
func (e *Edge) Shutdown(ctx context.Context) error {
	e.mu.Lock()
	if e.stopped {
		e.mu.Unlock()
		return nil
	}
	e.stopped = true
	srv := e.srv
	e.mu.Unlock()
	var err error
	if srv != nil {
		err = srv.Shutdown(ctx)
		if err != nil {
			_ = srv.Close()
		}
		select {
		case <-e.done:
		case <-ctx.Done():
		}
	}
	if e.qad != nil {
		if qerr := e.qad.Close(); err == nil {
			err = qerr
		}
	}
	return err
}
