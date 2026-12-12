package aghub_test

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"sort"
	"strings"
	"sync"
	"testing"

	"github.com/ANetResearch/ANetCore/dirbox"
	"github.com/ANetResearch/ANetCore/relayauth"

	"github.com/ANetResearch/ANetHub/internal/aghub"
	"github.com/ANetResearch/ANetHub/internal/wire3"
)

// Connectivity v2, 7.4: hub 0.4.0 answers a wire-3 request on the routes
// ANet Card firmware uses with the answer shapes of hub 0.3.3: the same
// statuses, the same header names, X-ANet-Wire: 3, and the same JSON
// members of the same types. The golden file was recorded by this test on
// hub 0.3.3 (commit ed81898, v0.3.3) with
//
//	WIRE3_CARD_SHAPES=record go test -run TestWire3CardRouteShapes ./internal/aghub
//
// and this tree must answer the same flow with the same shapes.

const cardShapesFile = "testdata/wire3_card_shapes.json"

// exchange is the shape of one request and its answer.
type exchange struct {
	Request string   `json:"request"`
	Status  int      `json:"status"`
	Headers []string `json:"headers"`
	Wire    string   `json:"wire"`
	Body    any      `json:"body"`
	// Values are the top-level members whose values do not depend on keys
	// or time: the wire, the reason codes and sentences, the states.
	Values map[string]any `json:"values,omitempty"`
}

// keptValues are the members exchange.Values records.
var keptValues = map[string]bool{"wire": true, "reason": true, "error": true, "status": true,
	"keys_status": true, "card_status": true, "recipient_quiet": true, "acked": true, "stored": true}

// recorder records the exchanges http.DefaultClient makes.
type recorder struct {
	mu   sync.Mutex
	next http.RoundTripper
	log  []exchange
}

var aidInPath = regexp.MustCompile(`bafy[a-z2-7]{50,}`)

func (r *recorder) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := r.next.RoundTrip(req)
	if err != nil {
		return resp, err
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	resp.Body = io.NopCloser(bytes.NewReader(b))
	var names []string
	for k := range resp.Header {
		switch k {
		case "Date", "Content-Length":
			continue
		}
		names = append(names, k)
	}
	sort.Strings(names)
	var v any
	if len(b) > 0 {
		dec := json.NewDecoder(bytes.NewReader(b))
		dec.UseNumber()
		if dec.Decode(&v) != nil {
			v = "<not json>"
		}
	}
	var values map[string]any
	if m, ok := v.(map[string]any); ok {
		for k, x := range m {
			if keptValues[k] {
				if values == nil {
					values = map[string]any{}
				}
				values[k] = x
			}
		}
	}
	r.mu.Lock()
	r.log = append(r.log, exchange{Values: values,
		Request: req.Method + " " + aidInPath.ReplaceAllString(req.URL.Path, "{aid}"),
		Status:  resp.StatusCode, Headers: names, Wire: resp.Header.Get("X-ANet-Wire"), Body: shapeOf(v),
	})
	r.mu.Unlock()
	return resp, nil
}

// shapeOf replaces every value by its JSON type, keeping object members
// and the union of array element shapes.
func shapeOf(v any) any {
	switch x := v.(type) {
	case nil:
		return "null"
	case bool:
		return "bool"
	case json.Number:
		if strings.ContainsAny(x.String(), ".eE") {
			return "number"
		}
		return "integer"
	case string:
		return "string"
	case []any:
		if len(x) == 0 {
			return []any{}
		}
		return []any{shapeOf(x[0])}
	case map[string]any:
		out := map[string]any{}
		for k, e := range x {
			out[k] = shapeOf(e)
		}
		return out
	}
	return "?"
}

// newCardHub is a test hub mounted as anet-hub mounts it (cmd/anet-hub
// newRoot and hubHandler): /hub/identity beside the kernel, under the wire
// contract.
func newCardHub(t *testing.T) *httptest.Server {
	t.Helper()
	id := aghub.HubIdentityForTest(t)
	store, err := aghub.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	store.SetHubKey(id.Ctrl)
	s := aghub.NewServer(store)
	s.SetHubAID(id.AID)
	id.DirMaxBits = s.DirMaxBits
	root := http.NewServeMux()
	root.Handle("/hub/identity", id.Handler())
	root.Handle("/", s.Handler())
	srv := httptest.NewServer(wire3.Contract(root))
	t.Cleanup(func() { srv.Close(); store.Close() })
	testHubAID.Store(srv.URL, id.AID)
	testHubStores.Store(srv.URL, store)
	testHubCtrl.Store(srv.URL, id.Ctrl)
	testHubServers.Store(srv.URL, s)
	return srv
}

func TestWire3CardRouteShapes(t *testing.T) {
	srv := newCardHub(t)
	rec := &recorder{next: http.DefaultTransport}
	prev := http.DefaultClient.Transport
	http.DefaultClient.Transport = rec
	defer func() { http.DefaultClient.Transport = prev }()

	get := func(path string) {
		req := newRequest(t, srv, http.MethodGet, path, nil)
		req.Header.Del("Content-Type")
		send(t, req)
	}
	post := func(path, body string) {
		send(t, newRequest(t, srv, http.MethodPost, path, []byte(body)))
	}

	// GET /hub/identity, POST /register, POST /agents/{aid}/keys.
	get("/hub/identity")
	alice, err := aghub.NewAgentForTest()
	if err != nil {
		t.Fatal(err)
	}
	bob, err := aghub.NewAgentForTest()
	if err != nil {
		t.Fatal(err)
	}
	registerWithKeys(t, srv, alice, "alice", nil)
	registerWithKeys(t, srv, bob, "bob", nil)

	// POST /directory:bucket.
	h, err := dirbox.Hash(bob.AID())
	if err != nil {
		t.Fatal(err)
	}
	bucketQuery(t, srv, "", bucketBody(t, h, 0, ""))

	// POST /relay/session, POST /relay/send.
	code, b, _ := relaySend(t, srv, alice, bob.AID(), testEnvelope(t, bob.AID(), []byte("card shapes")))
	if code != http.StatusOK {
		t.Fatalf("send: %d %s", code, b)
	}
	var sent struct{ RID string }
	_ = json.Unmarshal(b, &sent)

	// POST /relay/poll, POST /relay/ack, POST /relay/status.
	p := relayPoll(t, srv, bob)
	if len(p.Messages) != 1 {
		t.Fatalf("poll: %+v", p)
	}
	relayAck(t, srv, bob, p.Messages[0].ID)
	handle := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{5}, 16))
	post("/relay/status", `{"items":[{"rid":"`+sent.RID+`","handle":"`+handle+`"}]}`)

	// Refusals on the same routes: an unknown member, a bad signature, an
	// unknown recipient.
	signedDo(t, srv, bob, relayauth.ActionPoll, http.MethodPost, "/relay/poll", map[string]any{"wait_ms": 1000})
	req := signedRequest(t, srv, bob, relayauth.ActionPoll, http.MethodPost, "/relay/poll", map[string]any{})
	req.Header.Set(relayauth.HeaderSig, strings.Repeat("A", 86))
	send(t, req)
	post("/relay/status", `{"items":[]}`)
	post("/directory:bucket", `{"prefix":"AA","bits":99}`)
	get("/hub/identity")

	rec.mu.Lock()
	got := rec.log
	rec.mu.Unlock()
	if os.Getenv("WIRE3_CARD_SHAPES") == "record" {
		b, err := json.MarshalIndent(got, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(cardShapesFile, append(b, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
		t.Logf("recorded %d exchanges", len(got))
		return
	}
	raw, err := os.ReadFile(cardShapesFile)
	if err != nil {
		t.Fatal(err)
	}
	var want []exchange
	if err := json.Unmarshal(raw, &want); err != nil {
		t.Fatal(err)
	}
	if len(got) != len(want) {
		t.Fatalf("%d exchanges, hub 0.3.3 made %d", len(got), len(want))
	}
	for i := range want {
		g, _ := json.Marshal(got[i])
		w, _ := json.Marshal(want[i])
		if !bytes.Equal(g, w) {
			t.Errorf("exchange %d (%s):\n got %s\nwant %s", i, want[i].Request, g, w)
		}
		if got[i].Wire != "3" {
			t.Errorf("exchange %d (%s) states wire %q", i, got[i].Request, got[i].Wire)
		}
	}
}
