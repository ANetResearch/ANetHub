package main

// The edge listener, the embedded relay, QAD and relay admission
// (connectivity v2, 4.3; work package H3): the flags of 4.3.1, the token
// master secret, and starting the edge beside the API listener. The
// listener itself is internal/edge; admission is internal/aghub
// (tokens.go, peeradmit.go).

import (
	"context"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"sync"
	"syscall"
	"time"

	"github.com/ANetResearch/ANetCore/fedroster"

	"github.com/ANetResearch/ANetHub/internal/aghub"
	"github.com/ANetResearch/ANetHub/internal/edge"
)

// edgeFlags are the flags of 4.3.1 that package H3 adds. --relay-url and
// the channel budgets are package H1's (hubFlags).
type edgeFlags struct {
	listen      *string
	cert        *string
	key         *string
	qadListen   *string
	clientRate  *int64
	maxClients  *int
	inboundRate *int64
	tokenKey    *string
}

func defineEdgeFlags(fs *flag.FlagSet) *edgeFlags {
	return &edgeFlags{
		listen: fs.String("edge-listen", "",
			"TLS listener for the relay (/relay, /ping) and the push and watch channels, e.g. "+edge.DefaultListen+
				"; empty: no edge listener, no relay and no QAD (needs --relay-url)"),
		cert: fs.String("edge-cert", edge.DefaultCertFile,
			"the hub's TLS certificate chain for the edge listener and QAD; read again every 12 h and on SIGHUP"),
		key: fs.String("edge-key", edge.DefaultKeyFile, "the private key of --edge-cert"),
		qadListen: fs.String("qad-listen", "",
			"UDP address of the QUIC address discovery service, e.g. "+edge.DefaultQADListen+"; empty: none"),
		clientRate: fs.Int64("relay-client-rate", edge.DefaultClientRate,
			"bytes per second the relay reads from one client"),
		maxClients: fs.Int("relay-max-clients", edge.DefaultMaxClients,
			"relay clients past which new ones are refused (503)"),
		inboundRate: fs.Int64("relay-inbound-rate", edge.DefaultInboundRate,
			"bytes per second the relay forwards to one destination over all its sources; 0 or less: no cap"),
		tokenKey: fs.String("peer-token-key", "",
			"relay admission token master secret (32 bytes, mode 0600, made at the first start); empty: "+
				aghub.PeerTokenKeyFile+" in the data directory"),
	}
}

// tokenKeyPath is --peer-token-key, or its default in the data directory.
func (f *hubFlags) tokenKeyPath() string {
	if p := *f.edge.tokenKey; p != "" {
		return p
	}
	return filepath.Join(*f.data, aghub.PeerTokenKeyFile)
}

// startAdmission prepares relay admission before serving: the token master
// secret, the admission table in memory and the janitor. The watch for bans
// another process writes starts once the federation module is wired
// (SyncPeerBans, in main), so that its first pass can report them.
func startAdmission(ctx context.Context, f *hubFlags, srv *aghub.Server) error {
	master, err := aghub.LoadPeerTokenMaster(f.tokenKeyPath())
	if err != nil {
		return err
	}
	srv.SetPeerTokenMaster(master)
	if err := srv.LoadPeerAdmissions(); err != nil {
		return err
	}
	if _, err := srv.TokenKeys(time.Now()); err != nil {
		return err
	}
	go srv.RunPeerAdmissionJanitor(ctx)
	return nil
}

// checkEdgeFlags refuses edge flags that cannot serve, before anything is
// opened: QAD without the edge listener, the edge listener without the relay
// URL. With a nil console it only reports.
func checkEdgeFlags(f *hubFlags, c *console) (code int, bad bool) {
	key := ""
	switch {
	case *f.edge.listen == "" && *f.edge.qadListen != "":
		key = "edge.qad_needs_edge"
	case *f.edge.listen != "" && *f.relayURL == "":
		key = "edge.needs_relay_url"
	default:
		return 0, false
	}
	if c == nil {
		r, _ := textRowFor(key)
		return r.Exit, true
	}
	return c.say(key, nil), true
}

// startEdge starts the edge listener and QAD when --edge-listen is set, and
// reads the certificate again every 12 hours and on SIGHUP. It returns nil
// when there is no edge listener.
func startEdge(ctx context.Context, f *hubFlags, srv *aghub.Server) (*edge.Edge, error) {
	if code, bad := checkEdgeFlags(f, nil); bad {
		return nil, fmt.Errorf("edge flags (exit %d)", code)
	}
	if *f.edge.listen == "" {
		handleHUP(ctx, nil)
		return nil, nil
	}
	certs, err := edge.LoadCerts(*f.edge.cert, *f.edge.key)
	if err != nil {
		return nil, err
	}
	inbound := *f.edge.inboundRate
	if inbound <= 0 {
		inbound = -1
	}
	e, err := edge.New(edge.Config{
		Listen: *f.edge.listen, QADListen: *f.edge.qadListen, Certs: certs, RelayURL: *f.relayURL,
		ClientRate: *f.edge.clientRate, MaxClients: *f.edge.maxClients, InboundRate: inbound,
		AdmittedUntil: srv.PeerAdmittedUntil, Push: srv.PushHandler(), Watch: srv.WatchHandler(),
	})
	if err != nil {
		return nil, err
	}
	srv.SetRelayDisconnect(e.Disconnect)
	// The hub record states the relay up while the listener serves
	// (package H2's record, through LocalRelayState; review M-4).
	srv.SetEdgeState(func() string {
		if e.State() == "up" {
			return fedroster.StateUp
		}
		return fedroster.StateDown
	})
	if err := e.Start(); err != nil {
		return nil, err
	}
	go e.RunCertReload(ctx, edge.DefaultCertReload)
	handleHUP(ctx, certs)
	log.Printf("anet-hub edge listening on %s (QAD %s)", *f.edge.listen, orNone(*f.edge.qadListen))
	return e, nil
}

// earlyHUP is the SIGHUP channel main opens before anything else
// (catchHUP); the first handleHUP takes it over.
var (
	earlyHUPMu sync.Mutex
	earlyHUP   chan os.Signal
)

// catchHUP catches SIGHUP from the start of the process (review L-4): Go's
// default action for SIGHUP ends the process, and systemd does not restart
// a hub that a signal ended under Restart=on-failure, so a reload during
// start-up (the certbot hook's systemctl reload) would stop the hub. A
// SIGHUP received before handleHUP runs is held and acted on when it does.
func catchHUP() {
	earlyHUPMu.Lock()
	defer earlyHUPMu.Unlock()
	if earlyHUP == nil {
		earlyHUP = make(chan os.Signal, 1)
		signal.Notify(earlyHUP, syscall.SIGHUP)
	}
}

// takeEarlyHUP hands the channel of catchHUP to its first caller.
func takeEarlyHUP() chan os.Signal {
	earlyHUPMu.Lock()
	defer earlyHUPMu.Unlock()
	ch := earlyHUP
	earlyHUP = nil
	return ch
}

// handleHUP reads the certificate again on every SIGHUP (the unit's
// ExecReload, which the certbot deploy hook runs) until ctx ends, including
// one received since catchHUP and before this call. Without an edge listener
// there is nothing to read, and SIGHUP is only acknowledged in the log, so
// that a reload never stops the hub.
func handleHUP(ctx context.Context, certs *edge.Certs) {
	hup := make(chan os.Signal, 1)
	signal.Notify(hup, syscall.SIGHUP)
	if early := takeEarlyHUP(); early != nil {
		// hup is registered, so SIGHUP stays caught once early stops.
		signal.Stop(early)
		select {
		case sig := <-early:
			select {
			case hup <- sig:
			default: // one is pending already
			}
		default:
		}
	}
	go func() {
		defer signal.Stop(hup)
		for {
			select {
			case <-ctx.Done():
				return
			case <-hup:
				switch {
				case certs == nil:
					log.Printf("anet-hub: SIGHUP: no edge listener, nothing to reload")
				case certs.Reload() != nil:
					log.Printf("anet-hub: SIGHUP: the certificate files could not be read; the certificate in use stays")
				default:
					log.Printf("anet-hub: SIGHUP: certificate reloaded (valid until %s)", certs.NotAfter().UTC().Format(time.RFC3339))
				}
			}
		}
	}()
}

func orNone(s string) string {
	if s == "" {
		return "off"
	}
	return s
}

// logEdgeCounters logs the relay, QAD and admission counters every interval
// until ctx ends: numbers only.
func logEdgeCounters(ctx context.Context, srv *aghub.Server, e *edge.Edge, every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			c := srv.AdmissionCounters()
			if e != nil {
				for k, v := range e.Counters() {
					c[k] = v
				}
			}
			log.Printf("anet-hub: relay: %s", channelCountersLine(c))
		}
	}
}
