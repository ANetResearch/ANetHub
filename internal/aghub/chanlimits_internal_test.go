package aghub

import (
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"

	"github.com/ANetResearch/ANetHub/internal/wire3"
)

// The budgets of 3.1.6 and 3.2 (N-5), counted without connections.

func wantRefusal(t *testing.T, what string, tk *chanTicket, ref *wire3.Refusal, reason wire3.Reason) {
	t.Helper()
	if tk != nil || ref == nil || ref.Reason != reason || ref.RetryAfter <= 0 {
		t.Fatalf("%s: ticket %v refusal %+v, want %s with Retry-After", what, tk, ref, reason)
	}
}

func TestChanBudgetPush(t *testing.T) {
	b := newChanBudget(ChannelLimits{PushMax: 100_000, PushMaxProxied: 3, WatchMax: 10, WatchMaxProxied: 10})
	// Pending per address: 16; an accepted sub moves the connection to the
	// subscribed count of its address, which takes 256.
	var tickets []*chanTicket
	for i := 0; i < PushPendingPerAddr; i++ {
		tk, ref := b.admitPush("198.51.100.1", "", false)
		if ref != nil {
			t.Fatal(ref)
		}
		tickets = append(tickets, tk)
	}
	tk, ref := b.admitPush("198.51.100.1", "", false)
	wantRefusal(t, "17th pending", tk, ref, wire3.ReasonRateLimited)
	for _, tk := range tickets {
		tk.active()
	}
	for i := PushPendingPerAddr; i < PushSubscribedPerAddr; i++ {
		tk, ref := b.admitPush("198.51.100.1", "", false)
		if ref != nil {
			t.Fatalf("connection %d: %v", i, ref)
		}
		tk.active()
	}
	tk, ref = b.admitPush("198.51.100.1", "", false)
	wantRefusal(t, "257th subscribed", tk, ref, wire3.ReasonRateLimited)
	// Releasing one frees its place.
	tickets[0].release()
	tickets[0].release()
	if tk, ref = b.admitPush("198.51.100.1", "", false); ref != nil {
		t.Fatalf("after a release: %v", ref)
	}
	// Per IPv6 /48: 1,024 over many /64s.
	for i := 0; i < PushPer48; i++ {
		if _, ref := b.admitPush("2001:db8:7:"+strconv.Itoa(i)+"::/64", "2001:db8:7::/48", false); ref != nil {
			t.Fatalf("/48 connection %d: %v", i, ref)
		}
	}
	tk, ref = b.admitPush("2001:db8:7:ffff::/64", "2001:db8:7::/48", false)
	wantRefusal(t, "/48 full", tk, ref, wire3.ReasonRateLimited)
	// Proxied: 3.
	for i := 0; i < 3; i++ {
		if _, ref := b.admitPush("192.0.2."+strconv.Itoa(i), "", true); ref != nil {
			t.Fatal(ref)
		}
	}
	tk, ref = b.admitPush("192.0.2.9", "", true)
	wantRefusal(t, "proxied full", tk, ref, wire3.ReasonOverloaded)
	// The proxied budget of push leaves watch alone.
	if _, ref := b.admitWatch("192.0.2.9", "", true); ref != nil {
		t.Fatalf("a proxied watch while push's proxied budget is full: %v", ref)
	}
	b.close()
	tk, ref = b.admitPush("192.0.2.10", "", false)
	wantRefusal(t, "closing", tk, ref, wire3.ReasonShutdown)
}

func TestChanBudgetPendingTotals(t *testing.T) {
	b := newChanBudget(ChannelLimits{PushMax: 1_000_000, PushMaxProxied: 1_000_000, WatchMax: 1_000_000, WatchMaxProxied: 1_000_000})
	addr := func(i int) string {
		return "10." + strconv.Itoa(i/65536) + "." + strconv.Itoa(i/256%256) + "." + strconv.Itoa(i%256)
	}
	for i := 0; i < PushMaxPending; i++ {
		if _, ref := b.admitPush(addr(i), "", false); ref != nil {
			t.Fatalf("pending push %d: %v", i, ref)
		}
	}
	tk, ref := b.admitPush(addr(PushMaxPending), "", false)
	wantRefusal(t, "pending push full", tk, ref, wire3.ReasonOverloaded)
	// Watch has its own pending budget (N-5).
	var w []*chanTicket
	for i := 0; i < WatchMaxPending; i++ {
		tk, ref := b.admitWatch(addr(i), "", false)
		if ref != nil {
			t.Fatalf("pending watch %d: %v", i, ref)
		}
		w = append(w, tk)
	}
	tk, ref = b.admitWatch(addr(WatchMaxPending), "", false)
	wantRefusal(t, "pending watch full", tk, ref, wire3.ReasonOverloaded)
	w[0].active()
	if _, ref := b.admitWatch(addr(WatchMaxPending), "", false); ref != nil {
		t.Fatalf("a watch after one became active: %v", ref)
	}
	if p, pp, wt, wp := b.counts(); p != PushMaxPending || pp != PushMaxPending || wt != WatchMaxPending+1 || wp != WatchMaxPending {
		t.Fatalf("counts %d %d %d %d", p, pp, wt, wp)
	}
}

func TestChanBudgetWatch(t *testing.T) {
	b := newChanBudget(ChannelLimits{PushMax: 10, PushMaxProxied: 10, WatchMax: 100_000, WatchMaxProxied: 2})
	for i := 0; i < WatchPerAddr; i++ {
		tk, ref := b.admitWatch("198.51.100.7", "", false)
		if ref != nil {
			t.Fatal(ref)
		}
		tk.active()
	}
	tk, ref := b.admitWatch("198.51.100.7", "", false)
	wantRefusal(t, "257th watch of an address", tk, ref, wire3.ReasonRateLimited)
	for i := 0; i < WatchPer48; i++ {
		if _, ref := b.admitWatch("2001:db8:9:"+strconv.Itoa(i)+"::/64", "2001:db8:9::/48", false); ref != nil {
			t.Fatal(ref)
		}
	}
	tk, ref = b.admitWatch("2001:db8:9:ffff::/64", "2001:db8:9::/48", false)
	wantRefusal(t, "/48 watch full", tk, ref, wire3.ReasonRateLimited)
	b.admitWatch("192.0.2.1", "", true)
	b.admitWatch("192.0.2.2", "", true)
	tk, ref = b.admitWatch("192.0.2.3", "", true)
	wantRefusal(t, "proxied watch full", tk, ref, wire3.ReasonOverloaded)
	b2 := newChanBudget(ChannelLimits{WatchMax: 1, WatchMaxProxied: 1})
	b2.admitWatch("192.0.2.1", "", false)
	tk, ref = b2.admitWatch("192.0.2.2", "", false)
	wantRefusal(t, "--watch-max", tk, ref, wire3.ReasonOverloaded)
}

// The client's networks: the address (IPv6 /64) as the rate limits key it,
// its /48, and whether it came through the local proxy.
func TestClientNets(t *testing.T) {
	r := httptest.NewRequest(http.MethodGet, "/v4/push", nil)
	r.RemoteAddr = "127.0.0.1:40000"
	r.Header.Set("X-Real-IP", "2001:db8:1:2:3:4:5:6")
	addr, n48, proxied := clientNets(r)
	if n48 != "2001:db8:1::/48" || !proxied || addr == "" {
		t.Fatalf("%q %q %v", addr, n48, proxied)
	}
	r.Header.Set("X-Real-IP", "2001:db8:1:2:9:9:9:9")
	if addr2, _, _ := clientNets(r); addr2 != addr {
		t.Fatalf("two addresses of one /64: %q %q", addr, addr2)
	}
	r = httptest.NewRequest(http.MethodGet, "/v4/push", nil)
	r.RemoteAddr = "203.0.113.5:40000"
	if _, n48, proxied := clientNets(r); n48 != "" || proxied {
		t.Fatalf("a direct IPv4 client: %q %v", n48, proxied)
	}
}

func TestChannelLimitsCheck(t *testing.T) {
	if err := DefaultChannelLimits().Check(); err != nil {
		t.Fatal(err)
	}
	if err := (ChannelLimits{PushMax: 1, PushMaxProxied: -1}).Check(); err == nil {
		t.Fatal("a negative limit passed")
	}
	if l := DefaultChannelLimits(); l.PushMax != 50_000 || l.PushMaxProxied != 400 || l.WatchMax != 100_000 || l.WatchMaxProxied != 100 {
		t.Fatalf("defaults %+v", l)
	}
}

// The subscribed budget of an address is checked again when a pending
// connection subscribes (review L-5): pending connections admitted while
// the address had room cannot carry it past PushSubscribedPerAddr.
func TestChanBudgetSubscribedAtActivation(t *testing.T) {
	b := newChanBudget(ChannelLimits{PushMax: 100_000, PushMaxProxied: 100_000, WatchMax: 10, WatchMaxProxied: 10})
	const addr = "198.51.100.9"
	for b.pushSubByAddr[addr] < PushSubscribedPerAddr-6 {
		tk, ref := b.admitPush(addr, "", false)
		if ref != nil {
			t.Fatal(ref)
		}
		if !tk.activate() {
			t.Fatal("activation refused below the budget")
		}
	}
	var pending []*chanTicket
	for i := 0; i < PushPendingPerAddr; i++ {
		tk, ref := b.admitPush(addr, "", false)
		if ref != nil {
			t.Fatal(ref)
		}
		pending = append(pending, tk)
	}
	ok := 0
	for _, tk := range pending {
		if tk.activate() {
			ok++
		}
	}
	if ok != 6 || b.pushSubByAddr[addr] != PushSubscribedPerAddr || b.pushPendingByAddr[addr] != PushPendingPerAddr-6 {
		t.Fatalf("%d activated; subscribed %d, pending %d", ok, b.pushSubByAddr[addr], b.pushPendingByAddr[addr])
	}
	pending[len(pending)-1].release()
	if b.pushPendingByAddr[addr] != PushPendingPerAddr-7 {
		t.Fatal("a refused activation left the ticket uncounted")
	}
}
