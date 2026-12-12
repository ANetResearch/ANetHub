package aghub

import (
	"encoding/json"
	"errors"
	"testing"

	"github.com/ANetResearch/ANetCore/wire"
	"github.com/ANetResearch/ANetCore/wire/wsframe"
)

// The frame decoders of the push and watch channels (3.1.4, 3.2) on any
// input: no panic; a frame they accept has every required member, and
// decoding its own encoding again accepts it again. They agree with the
// registry's definition of the frames (wire/wsframe): a frame one accepts
// the other accepts, except that an ack whose items are not valid is the
// decoder's to refuse item by item (bad_ack_item, DLV-W-14) and the
// registry's as a bad frame.
func FuzzPushFrames(f *testing.F) {
	reg, err := wire.Load()
	if err != nil {
		f.Fatal(err)
	}
	pushCh, watchCh := reg.Channel("push"), reg.Channel("watch")
	aid := "bafyreihnnooeomsi5widaw5oc2xiisivmuipzalyxxb7mybqwu4uj7ipay"
	for _, s := range []string{
		`{"t":"sub","aid":"` + aid + `","seq":0,"ts":1,"authority":"hub.example.org","sig":"` +
			"-6kYHhNycQ8JafjX_zsune07vcPgLbSux7mol5ZP9Cf_M6aEDYW0u75dNMbCABcnF1c5ZWIsrLV1X15hCeWyDg" + `","after":0}`,
		`{"t":"unsub","aid":"` + aid + `"}`,
		`{"t":"ack","ref":1,"aid":"` + aid + `","items":[{"id":1}]}`,
		`{"t":"defer","aid":"` + aid + `","ids":[1,2]}`,
		`{"t":"redo","aid":"` + aid + `","after":3}`,
		`{"t":"notice_req","aid":"` + aid + `"}`,
		`{"t":"watch","items":[{"rid":"AAAAAAAAAAAAAAAAAAAAAA","handle":"AAAAAAAAAAAAAAAAAAAAAA"}],"via_hub":"` + aid + `"}`,
		`{"t":"got","rids":["AAAAAAAAAAAAAAAAAAAAAA"]}`,
		`{"t":"redo","aid":"` + aid + `","after":9007199254740992}`,
		`{"t":"sub","aid":null}`, `[]`, `{"t":1}`, "",
	} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, raw []byte) {
		typ, err := frameType(raw)
		if err != nil {
			return
		}
		ch := pushCh
		if typ == "watch" || typ == "got" {
			ch = watchCh
		}
		_, regErr := wsframe.Validate(ch, "node", raw)
		var v interface{ check() error }
		switch typ {
		case "sub":
			v = &subFrame{}
		case "unsub", "notice_req":
			v = &aidFrame{}
		case "ack":
			v = &ackFrame{}
		case "defer":
			v = &deferFrame{}
		case "redo":
			v = &redoFrame{}
		case "watch":
			v = &watchFrame{}
		case "got":
			v = &gotFrame{}
		default:
			return
		}
		if err := decodeFrame(raw, v); err != nil {
			if regErr == nil && typ != "ack" {
				t.Fatalf("%s: the registry takes it, the decoder refuses it: %v", raw, err)
			}
			return
		}
		if regErr != nil && typ != "ack" && !errors.Is(regErr, wsframe.ErrTooLarge) {
			t.Fatalf("%s: the decoder takes it, the registry refuses it: %v", raw, regErr)
		}
		again, err := json.Marshal(v)
		if err != nil {
			t.Fatalf("%s: re-encoding an accepted frame: %v", raw, err)
		}
		w := v
		switch v.(type) {
		case *subFrame:
			w = &subFrame{}
		case *aidFrame:
			w = &aidFrame{}
		case *ackFrame:
			w = &ackFrame{}
		case *deferFrame:
			w = &deferFrame{}
		case *redoFrame:
			w = &redoFrame{}
		case *watchFrame:
			w = &watchFrame{}
		case *gotFrame:
			w = &gotFrame{}
		}
		if err := decodeFrame(again, w); err != nil {
			t.Fatalf("%s accepted, its encoding %s refused: %v", raw, again, err)
		}
		if f, ok := v.(*ackFrame); ok {
			decodeAckFrameItems(f.Items)
		}
	})
}
