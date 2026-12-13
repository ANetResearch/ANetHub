package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"database/sql"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/ANetResearch/ANetHub/internal/aghub"
	"github.com/ANetResearch/ANetHub/internal/edge/edgetest"
)

// The relay at 10,000 clients (connectivity v2, 10.2 H3 and 8.1): the hub
// runs as its own process, built from this tree, with its edge listener;
// 10,000 admitted endpoints connect over TLS and complete the protocol v3
// handshake; datagrams still pass between them; hub and test stay under
// the 4 GiB a load test may use.
//
// It runs only when asked:
//
//	ANETHUB_RELAY_LOAD=10000 go test -run TestRelayTenThousandClients -v -timeout 30m ./cmd/anet-hub
//
// The test ends the hub it started by its process ID.
func TestRelayTenThousandClients(t *testing.T) {
	n, _ := strconv.Atoi(os.Getenv("ANETHUB_RELAY_LOAD"))
	if n <= 0 {
		t.Skip("set ANETHUB_RELAY_LOAD to the number of relay clients (10000 for the acceptance run)")
	}
	dir := t.TempDir()
	bin := filepath.Join(dir, "anet-hub")
	if out, err := exec.Command("go", "build", "-o", bin, ".").CombinedOutput(); err != nil {
		t.Fatalf("building anet-hub: %v\n%s", err, out)
	}
	data := filepath.Join(dir, "data")
	store, err := aghub.Open(data)
	if err != nil {
		t.Fatal(err)
	}
	store.Close()

	// The endpoints, admitted in the hub's table before it starts.
	keys := make([]ed25519.PrivateKey, n)
	db, err := sql.Open("sqlite", filepath.Join(data, "hub.db"))
	if err != nil {
		t.Fatal(err)
	}
	tx, err := db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	exp := time.Now().Add(24 * time.Hour).Truncate(time.Hour).UnixMilli()
	for i := range keys {
		_, k, _ := ed25519.GenerateKey(rand.Reader)
		keys[i] = k
		if _, err := tx.Exec(`INSERT INTO peer_admit(endpoint, origin, exp) VALUES(?, 'local', ?)`, k.Public().(ed25519.PublicKey), exp); err != nil {
			t.Fatal(err)
		}
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	db.Close()

	ca, err := edgetest.NewCA()
	if err != nil {
		t.Fatal(err)
	}
	certFile, keyFile, err := ca.WriteLeaf(t.TempDir(), 2)
	if err != nil {
		t.Fatal(err)
	}
	free := func(network string) string {
		if network == "udp" {
			pc, err := net.ListenPacket("udp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer pc.Close()
			return pc.LocalAddr().String()
		}
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		return ln.Addr().String()
	}
	api, edgeAddr, qadAddr := free("tcp"), free("tcp"), free("udp")
	relayURL := "https://" + edgeAddr + "/"
	cmd := exec.Command(bin, "--addr", api, "--data", data, "--edge-listen", edgeAddr, "--qad-listen", qadAddr,
		"--relay-url", relayURL, "--edge-cert", certFile, "--edge-key", keyFile)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	logf, err := os.Create(filepath.Join(dir, "hub.log"))
	if err != nil {
		t.Fatal(err)
	}
	defer logf.Close()
	cmd.Stdout, cmd.Stderr = logf, logf
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	pid := cmd.Process.Pid
	t.Logf("hub process %d, edge %s", pid, edgeAddr)
	defer func() {
		// Only the process this test started, by its process ID.
		_ = cmd.Process.Signal(syscall.SIGTERM)
		done := make(chan struct{})
		go func() { _ = cmd.Wait(); close(done) }()
		select {
		case <-done:
		case <-time.After(30 * time.Second):
			_ = cmd.Process.Kill()
			<-done
		}
	}()
	waitForHub(t, "http://"+api)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	opts := edgetest.Options{TLS: &tls.Config{RootCAs: ca.Pool()}, QueueDepth: 8}
	clients := make([]*edgetest.Client, n)
	var failed atomic.Int64
	var firstErr atomic.Value
	sem := make(chan struct{}, 128) // under the relay's 256 pending handshakes
	var wg sync.WaitGroup
	start := time.Now()
	for i := range keys {
		wg.Add(1)
		sem <- struct{}{}
		go func(i int) {
			defer wg.Done()
			defer func() { <-sem }()
			var c *edgetest.Client
			var err error
			for try := 0; try < 3; try++ {
				dctx, dcancel := context.WithTimeout(ctx, 30*time.Second)
				// Each client from its own loopback address, consecutive
				// clients in 64 different IPv4 /24s, as from many hosts:
				// the edge bounds the connections of one address and one
				// /24 that are not yet authenticated.
				o := opts
				o.LocalAddr = fmt.Sprintf("127.%d.%d.%d", 1+i%64, (i/64)/250, (i/64)%250+1)
				c, err = edgetest.Dial(dctx, relayURL, keys[i], o)
				dcancel()
				if err == nil {
					break
				}
				time.Sleep(100 * time.Millisecond)
			}
			if err != nil {
				failed.Add(1)
				firstErr.CompareAndSwap(nil, err.Error())
				return
			}
			clients[i] = c
		}(i)
	}
	wg.Wait()
	if f := failed.Load(); f > 0 {
		t.Fatalf("%d of %d clients failed to connect; the first: %v", f, n, firstErr.Load())
	}
	t.Logf("%d relay clients connected in %s", n, time.Since(start).Round(time.Millisecond))

	// Datagrams still pass: 100 pairs, each answered first so that the
	// unsolicited limit is not what is measured.
	pairs := min(100, n/2)
	pstart := time.Now()
	for p := 0; p < pairs; p++ {
		a, b := clients[2*p], clients[2*p+1]
		for _, d := range [][2]*edgetest.Client{{b, a}, {a, b}} {
			if err := d[0].Send(ctx, d[1].ID(), []byte("load")); err != nil {
				t.Fatal(err)
			}
			rctx, rcancel := context.WithTimeout(ctx, 10*time.Second)
			_, payload, err := d[1].Recv(rctx)
			rcancel()
			if err != nil || string(payload) != "load" {
				t.Fatalf("pair %d: %q %v", p, payload, err)
			}
		}
	}
	t.Logf("%d datagram round trips among %d clients in %s", pairs, n, time.Since(pstart).Round(time.Millisecond))

	time.Sleep(5 * time.Second)
	rss, hwm := procMemory(t, pid)
	self, _ := procMemory(t, os.Getpid())
	t.Logf("hub: VmRSS %d MiB, VmHWM %d MiB, %d KiB per relay client; test process: VmRSS %d MiB",
		rss>>20, hwm>>20, rss/int64(n)>>10, self>>20)
	if rss+self > 4<<30 {
		t.Errorf("hub and test hold %d MiB together, more than the 4 GiB a load test may use", (rss+self)>>20)
	}
	ended := 0
	for _, c := range clients {
		select {
		case <-c.Ended():
			ended++
		default:
		}
	}
	if ended != 0 {
		t.Errorf("%d of %d relay sessions ended during the run", ended, n)
	}
	for _, c := range clients {
		c.Close()
	}
}
