package main

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/ANetResearch/ANetCore/identity"
	"github.com/ANetResearch/ANetCore/identity/identitytest"
	"github.com/ANetResearch/ANetCore/relayauth"

	"github.com/ANetResearch/ANetHub/internal/aghub"
)

// The memory of idle push connections (connectivity v2, 3.1; work package
// H1 acceptance): 10,000 subscribed, idle WebSockets cost the hub at most
// 1 GiB of resident memory. The hub runs as its own process, built from
// this tree, so that its resident set is measured alone.
//
// It runs only when asked, since it opens 10,000 connections:
//
//	ANETHUB_PUSH_LOAD=10000 go test -run TestPushIdleConnectionsMemory -timeout 30m ./cmd/anet-hub
//
// The test ends the hub it started by its process ID.

const loadHubRSSLimit = 1 << 30 // 1 GiB

func TestPushIdleConnectionsMemory(t *testing.T) {
	n, _ := strconv.Atoi(os.Getenv("ANETHUB_PUSH_LOAD"))
	if n <= 0 {
		t.Skip("set ANETHUB_PUSH_LOAD to the number of connections to open (10000 for the acceptance run)")
	}
	dir := t.TempDir()
	bin := filepath.Join(dir, "anet-hub")
	if out, err := exec.Command("go", "build", "-o", bin, ".").CombinedOutput(); err != nil {
		t.Fatalf("building anet-hub: %v\n%s", err, out)
	}

	// The agents, written to the data directory before the hub starts.
	data := filepath.Join(dir, "data")
	agents := make([]*identity.Controller, n)
	store, err := aghub.Open(data)
	if err != nil {
		t.Fatal(err)
	}
	for i := range agents {
		c, err := identitytest.Agent()
		if err != nil {
			t.Fatal(err)
		}
		kel, err := identity.MarshalKEL(c.KEL())
		if err != nil {
			t.Fatal(err)
		}
		if err := store.PutAgent(c.AID(), "load"+strconv.Itoa(i), nil, kel); err != nil {
			t.Fatal(err)
		}
		agents[i] = c
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()
	base := "http://" + addr
	cmd := exec.Command(bin, "--addr", addr, "--data", data, "-public-url", base,
		"--push-max", strconv.Itoa(2*n), "--push-max-proxied", strconv.Itoa(2*n))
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
	t.Logf("hub process %d at %s", pid, base)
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

	hubAID := waitForHub(t, base)
	authority := addr

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var conns []*websocket.Conn
	var mu sync.Mutex
	var failed, ended atomic.Int64
	var firstErr atomic.Value
	sem := make(chan struct{}, 256) // under the pending budget of 2,000
	var wg sync.WaitGroup
	start := time.Now()
	for i := 0; i < n; i++ {
		wg.Add(1)
		sem <- struct{}{}
		go func(i int) {
			defer wg.Done()
			defer func() { <-sem }()
			ws, err := subscribeOne(ctx, base, hubAID, authority, agents[i], i)
			if err != nil {
				failed.Add(1)
				firstErr.CompareAndSwap(nil, err.Error())
				return
			}
			mu.Lock()
			conns = append(conns, ws)
			mu.Unlock()
			// Read, so that the pings of the hub are answered; the frames
			// (notices) are dropped.
			go func() {
				for {
					if _, _, err := ws.Read(ctx); err != nil {
						if ctx.Err() == nil {
							ended.Add(1)
						}
						return
					}
				}
			}()
		}(i)
	}
	wg.Wait()
	if f := failed.Load(); f > 0 {
		t.Fatalf("%d of %d subscriptions failed; the first: %v", f, n, firstErr.Load())
	}
	t.Logf("%d connections subscribed in %s", len(conns), time.Since(start).Round(time.Millisecond))

	// Idle across two ping cycles of the hub (hb 25 s).
	time.Sleep(55 * time.Second)
	rss, hwm := procMemory(t, pid)
	self, _ := procMemory(t, os.Getpid())
	t.Logf("hub: VmRSS %d MiB, VmHWM %d MiB, %d KiB per connection; test process: VmRSS %d MiB",
		rss>>20, hwm>>20, rss/int64(len(conns))>>10, self>>20)
	if rss > loadHubRSSLimit {
		t.Errorf("the hub holds %d MiB for %d idle connections, more than 1 GiB", rss>>20, len(conns))
	}
	if rss+self > 4<<30 {
		t.Errorf("hub and test hold %d MiB together, more than the 4 GiB a load test may use", (rss+self)>>20)
	}
	// Every connection is still open: the hub closed none while idle.
	if e := ended.Load(); e != 0 {
		t.Errorf("%d of %d connections ended while idle", e, len(conns))
	}
	cancel()
	for _, ws := range conns {
		_ = ws.Close(websocket.StatusNormalClosure, "")
	}
}

// waitForHub waits for the hub to answer /hub/identity and returns its AID.
func waitForHub(t *testing.T, base string) string {
	t.Helper()
	deadline := time.Now().Add(60 * time.Second)
	for time.Now().Before(deadline) {
		req, _ := http.NewRequest(http.MethodGet, base+"/hub/identity", nil)
		req.Header.Set("X-ANet-Wire", "4")
		resp, err := http.DefaultClient.Do(req)
		if err == nil {
			var id struct {
				AID  string `json:"aid"`
				Wire int    `json:"wire"`
			}
			err = json.NewDecoder(resp.Body).Decode(&id)
			resp.Body.Close()
			if err == nil && id.AID != "" {
				if id.Wire != 4 {
					t.Fatalf("/hub/identity states wire %d to a wire-4 caller", id.Wire)
				}
				return id.AID
			}
		}
		time.Sleep(200 * time.Millisecond)
	}
	t.Fatal("the hub did not start")
	return ""
}

// subscribeOne opens one push connection from its own client address and
// subscribes c.
func subscribeOne(ctx context.Context, base, hubAID, authority string, c *identity.Controller, i int) (*websocket.Conn, error) {
	dctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	hdr := http.Header{}
	hdr.Set("X-ANet-Wire", "4")
	hdr.Set("X-Real-IP", fmt.Sprintf("10.%d.%d.%d", i>>16&255, i>>8&255, i&255+1))
	ws, resp, err := websocket.Dial(dctx, "ws"+strings.TrimPrefix(base, "http")+aghub.PushPath,
		&websocket.DialOptions{Subprotocols: []string{aghub.PushSubprotocol}, HTTPHeader: hdr})
	if err != nil {
		if resp != nil {
			return nil, fmt.Errorf("upgrade: %s", resp.Status)
		}
		return nil, err
	}
	fail := func(err error) (*websocket.Conn, error) { _ = ws.CloseNow(); return nil, err }
	_, raw, err := ws.Read(dctx)
	if err != nil {
		return fail(err)
	}
	var hello struct{ Hub, Nonce string }
	if err := json.Unmarshal(raw, &hello); err != nil || hello.Hub != hubAID {
		return fail(fmt.Errorf("hello %s", raw))
	}
	nonce, err := base64.RawURLEncoding.DecodeString(hello.Nonce)
	if err != nil {
		return fail(err)
	}
	ts := uint64(time.Now().UnixMilli())
	pre, err := relayauth.PushPreimage(c.AID(), hubAID, ts, nonce, authority)
	if err != nil {
		return fail(err)
	}
	sig, seq := c.Sign(pre)
	sub, _ := json.Marshal(map[string]any{"t": "sub", "aid": c.AID(), "seq": seq, "ts": ts,
		"authority": authority, "sig": relayauth.EncodeSig(sig), "after": 0})
	if err := ws.Write(dctx, websocket.MessageText, sub); err != nil {
		return fail(err)
	}
	_, raw, err = ws.Read(dctx)
	if err != nil {
		return fail(err)
	}
	var ok struct{ T string }
	if json.Unmarshal(raw, &ok) != nil || ok.T != "sub_ok" {
		return fail(fmt.Errorf("answer to the sub: %s", raw))
	}
	return ws, nil
}

// procMemory reads VmRSS and VmHWM of a process, in bytes.
func procMemory(t *testing.T, pid int) (rss, hwm int64) {
	t.Helper()
	f, err := os.Open(fmt.Sprintf("/proc/%d/status", pid))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 2 {
			continue
		}
		kb, _ := strconv.ParseInt(fields[1], 10, 64)
		switch fields[0] {
		case "VmRSS:":
			rss = kb << 10
		case "VmHWM:":
			hwm = kb << 10
		}
	}
	return rss, hwm
}
