package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"flag"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/ANetResearch/ANetHub/internal/aghub"
	"github.com/ANetResearch/ANetHub/internal/edge"
	"github.com/ANetResearch/ANetHub/internal/edge/edgetest"
)

func edgeTestFlags(t *testing.T, args ...string) *hubFlags {
	t.Helper()
	fs := flag.NewFlagSet("anet-hub", flag.ContinueOnError)
	f := defineFlags(fs)
	if err := fs.Parse(args); err != nil {
		t.Fatal(err)
	}
	return f
}

// The flags of 4.3.1 and their defaults.
func TestEdgeFlagDefaults(t *testing.T) {
	f := edgeTestFlags(t, "--data", "/var/lib/anet-hub")
	if *f.edge.listen != "" || *f.edge.qadListen != "" || *f.edge.cert != edge.DefaultCertFile || *f.edge.key != edge.DefaultKeyFile ||
		*f.edge.clientRate != edge.DefaultClientRate || *f.edge.maxClients != edge.DefaultMaxClients ||
		*f.edge.inboundRate != edge.DefaultInboundRate {
		t.Fatalf("defaults %+v", *f.edge)
	}
	if got := f.tokenKeyPath(); got != filepath.Join("/var/lib/anet-hub", aghub.PeerTokenKeyFile) {
		t.Fatalf("token key %s", got)
	}
	f = edgeTestFlags(t, "--peer-token-key", "/etc/anet-hub/peer-token.key")
	if got := f.tokenKeyPath(); got != "/etc/anet-hub/peer-token.key" {
		t.Fatalf("token key %s", got)
	}
}

// startEdge refuses what cannot serve, and with no edge listener starts
// nothing.
func TestStartEdgeRefusals(t *testing.T) {
	dir := hubDir(t)
	store, err := aghub.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	srv := aghub.NewServer(store)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if e, err := startEdge(ctx, edgeTestFlags(t), srv); e != nil || err != nil {
		t.Fatalf("no edge listener: %v %v", e, err)
	}
	for name, args := range map[string][]string{
		"QAD without the edge":       {"--qad-listen", "127.0.0.1:0"},
		"the edge without relay URL": {"--edge-listen", "127.0.0.1:0"},
		"no certificate":             {"--edge-listen", "127.0.0.1:0", "--relay-url", "https://hub.example:8443/", "--edge-cert", filepath.Join(dir, "none.pem")},
	} {
		if _, err := startEdge(ctx, edgeTestFlags(t, args...), srv); err == nil {
			t.Errorf("%s: started", name)
		}
	}
}

// The edge listener started from the flags serves the relay, and SIGHUP
// reads the certificate again (the unit's ExecReload, run by the certbot
// hook) without stopping the hub.
func TestStartEdgeAndSIGHUP(t *testing.T) {
	dir := hubDir(t)
	store, err := aghub.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	srv := aghub.NewServer(store)
	ca, err := edgetest.NewCA()
	if err != nil {
		t.Fatal(err)
	}
	tlsDir := t.TempDir()
	certFile, keyFile, err := ca.WriteLeaf(tlsDir, 2)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()
	f := edgeTestFlags(t, "--data", dir, "--edge-listen", addr, "--qad-listen", "127.0.0.1:0", "--relay-url", "https://"+addr+"/",
		"--edge-cert", certFile, "--edge-key", keyFile)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	e, err := startEdge(ctx, f, srv)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		sctx, scancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer scancel()
		_ = e.Shutdown(sctx)
	}()
	serial := func() int64 {
		conn, err := tls.Dial("tcp", addr, &tls.Config{RootCAs: ca.Pool()})
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		return conn.ConnectionState().PeerCertificates[0].SerialNumber.Int64()
	}
	if serial() != 2 {
		t.Fatal("serial")
	}
	if _, _, err := ca.WriteLeaf(tlsDir, 3); err != nil {
		t.Fatal(err)
	}
	// SIGHUP to this test process, by its own process ID.
	if err := syscall.Kill(os.Getpid(), syscall.SIGHUP); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for serial() != 3 {
		if time.Now().After(deadline) {
			t.Fatal("SIGHUP did not reload the certificate")
		}
		time.Sleep(20 * time.Millisecond)
	}
	if c := e.Counters(); c["edge_cert_reloads"] != 1 || c["qad_conns"] != 0 {
		t.Fatalf("counters %v", c)
	}
	line := channelCountersLine(map[string]int64{"relay_clients": 3, "qad_reports": 1})
	if !strings.Contains(line, "relay_clients") {
		t.Fatalf("counter line %q", line)
	}
}

// The unit's ExecStart (9.3 item 1) parses with this binary's flags, and
// carries the edge listener, QAD and the reload of the certificate.
func TestTheUnitStartsTheEdge(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("..", "..", "deploy", "anet-hub.service"))
	if err != nil {
		t.Fatal(err)
	}
	unit := strings.ReplaceAll(string(b), "\\\n", " ")
	var exec string
	for _, line := range strings.Split(unit, "\n") {
		if v, ok := strings.CutPrefix(line, "ExecStart="); ok {
			exec = v
		}
	}
	args := strings.Fields(exec)
	if len(args) < 2 || !strings.HasSuffix(args[0], "/anet-hub") {
		t.Fatalf("ExecStart %q", exec)
	}
	f := edgeTestFlags(t, args[1:]...)
	if *f.edge.listen != ":8443" || *f.edge.qadListen != ":7842" || *f.edge.cert != edge.DefaultCertFile ||
		*f.edge.key != edge.DefaultKeyFile || *f.relayURL != "https://hub.agentnetwork.org.cn:8443/" {
		t.Fatalf("the unit's edge flags: %+v, relay URL %q", *f.edge, *f.relayURL)
	}
	for _, want := range []string{"ExecReload=/bin/kill -HUP $MAINPID", "RuntimeDirectory=anet-hub", "RuntimeDirectoryMode=0750", "CapabilityBoundingSet=\n"} {
		if !strings.Contains(unit, want) {
			t.Errorf("the unit lacks %q", want)
		}
	}
	// Review M-2: the descriptor limit holds the budgets the hub keeps at
	// once, with the edge's reserve of 8,192 for the rest of the process.
	var nofile int
	for _, line := range strings.Split(unit, "\n") {
		if v, ok := strings.CutPrefix(line, "LimitNOFILE="); ok {
			nofile, _ = strconv.Atoi(v)
		}
	}
	if need := *f.pushMax + *f.watchMax + *f.edge.maxClients + 8192; nofile < need {
		t.Errorf("LimitNOFILE=%d is below the budgets and the reserve, %d", nofile, need)
	}
}

// Edge flags that cannot serve are refused before anything is opened, with
// a sentence of text.go (exit 2).
func TestEdgeFlagsRefusedBeforeServing(t *testing.T) {
	for _, lang := range []string{"en", "zh"} {
		expectErr(t, cli(t, lang, "--qad-listen", ":7842"), 2, sentenceOf(lang, "edge.qad_needs_edge", nil))
		expectErr(t, cli(t, lang, "--edge-listen", ":8443"), 2, sentenceOf(lang, "edge.needs_relay_url", nil))
		if r := cli(t, lang, "--edge-listen", ":8443", "--relay-url", "https://hub.example:8443/", "--qad-listen", ":7842"); !r.served || r.code != 0 {
			t.Errorf("%s: complete edge flags: %+v", lang, r)
		}
	}
}

// Review L-4: a SIGHUP that arrives during start-up, after catchHUP and
// before the certificate holder exists, neither ends the process (Go's
// default action) nor is lost: the first handleHUP acts on it.
func TestSIGHUPDuringStartIsHeld(t *testing.T) {
	ca, err := edgetest.NewCA()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	certFile, keyFile, err := ca.WriteLeaf(dir, 2)
	if err != nil {
		t.Fatal(err)
	}
	certs, err := edge.LoadCerts(certFile, keyFile)
	if err != nil {
		t.Fatal(err)
	}
	catchHUP()
	if err := syscall.Kill(os.Getpid(), syscall.SIGHUP); err != nil { // this test process, by its own ID
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		earlyHUPMu.Lock()
		held := earlyHUP != nil && len(earlyHUP) == 1
		earlyHUPMu.Unlock()
		if held {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the early SIGHUP was not held")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if _, _, err := ca.WriteLeaf(dir, 3); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	handleHUP(ctx, certs)
	for {
		c, err := certs.GetCertificate(nil)
		if err != nil {
			t.Fatal(err)
		}
		leaf, err := x509.ParseCertificate(c.Certificate[0])
		if err != nil {
			t.Fatal(err)
		}
		if leaf.SerialNumber.Int64() == 3 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the held SIGHUP did not reload the certificate")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if takeEarlyHUP() != nil {
		t.Fatal("the early channel was not taken over")
	}
}
