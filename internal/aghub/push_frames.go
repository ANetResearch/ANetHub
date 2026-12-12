package aghub

import (
	"encoding/json"
	"errors"
	"fmt"

	"github.com/ANetResearch/ANetCore/seal"

	"github.com/ANetResearch/ANetHub/internal/wire3"
)

// The frames of the push and watch channels (connectivity v2, 3.1.4, 3.2).
//
// Every frame is one WebSocket text message holding one JSON object with the
// member t. A frame from a node is decoded strictly (CORE-E7, as a request
// body: wire3.DecodeStrict): an unknown member, a member given twice, a
// wrong type, a number that is not an integer, U+0000 in a text, invalid
// UTF-8 or anything after the object is a bad frame; so are a missing
// required member and a number above 2^53-1. A bad frame is answered with
// err bad_frame and the connection is closed with 4400.
//
// The frames the hub sends hold exactly the members of the frame table,
// optional ones only when they have a value, so a node that decodes them
// strictly reads them.

// maxFrameUint is the largest number a frame may carry (2^53-1): every
// number of a frame is exact in a JSON implementation that reads numbers as
// doubles.
const maxFrameUint = 1<<53 - 1

// errBadFrame is a frame that is not one the channel takes.
var errBadFrame = errors.New("hub: bad frame")

// frameType reads the t member of a frame, leniently; the strict decoding
// of the frame of that type follows and decides.
func frameType(raw []byte) (string, error) {
	var head struct {
		T *string `json:"t"`
	}
	if err := json.Unmarshal(raw, &head); err != nil || head.T == nil {
		return "", errBadFrame
	}
	return *head.T, nil
}

// decodeFrame decodes raw strictly into v, a pointer to a frame struct,
// and checks its required members and ranges (the frame's check method).
func decodeFrame(raw []byte, v interface{ check() error }) error {
	if err := wire3.DecodeStrict(raw, v); err != nil {
		return fmt.Errorf("%w: %v", errBadFrame, err)
	}
	return v.check()
}

// required reports a missing member.
func required(ok bool, member string) error {
	if !ok {
		return fmt.Errorf("%w: %s is missing", errBadFrame, member)
	}
	return nil
}

// inRange reports a number above maxFrameUint.
func inRange(v uint64, member string) error {
	if v > maxFrameUint {
		return fmt.Errorf("%w: %s is above 2^53-1", errBadFrame, member)
	}
	return nil
}

// validFrameAID reports an AID member that is not an AID in its one
// spelling.
func validFrameAID(aid *string, member string) error {
	if aid == nil {
		return required(false, member)
	}
	if !ValidAID(*aid) {
		return fmt.Errorf("%w: %s is not an AID", errBadFrame, member)
	}
	return nil
}

// ---- node to hub, push ----

// subFrame subscribes aid (3.1.3).
type subFrame struct {
	T         *string `json:"t"`
	AID       *string `json:"aid"`
	Seq       *uint64 `json:"seq"`
	TS        *uint64 `json:"ts"`
	Authority *string `json:"authority"`
	Sig       *string `json:"sig"`
	After     *uint64 `json:"after"`
}

// maxAuthority is the longest authority a sub may name.
const maxAuthority = 255

func (f *subFrame) check() error {
	if err := validFrameAID(f.AID, "aid"); err != nil {
		return err
	}
	for _, m := range []struct {
		v    *uint64
		name string
	}{{f.Seq, "seq"}, {f.TS, "ts"}, {f.After, "after"}} {
		if err := required(m.v != nil, m.name); err != nil {
			return err
		}
		if err := inRange(*m.v, m.name); err != nil {
			return err
		}
	}
	if err := required(f.Authority != nil, "authority"); err != nil {
		return err
	}
	if len(*f.Authority) == 0 || len(*f.Authority) > maxAuthority {
		return fmt.Errorf("%w: authority is empty or longer than %d bytes", errBadFrame, maxAuthority)
	}
	if err := required(f.Sig != nil, "sig"); err != nil {
		return err
	}
	if len(*f.Sig) != 86 {
		return fmt.Errorf("%w: sig is not 86 characters", errBadFrame)
	}
	return nil
}

// aidFrame is a frame of t and aid only: unsub, notice_req.
type aidFrame struct {
	T   *string `json:"t"`
	AID *string `json:"aid"`
}

func (f *aidFrame) check() error { return validFrameAID(f.AID, "aid") }

// ackFrame acknowledges rows of aid (3.1.4; the items as /relay/ack).
type ackFrame struct {
	T     *string        `json:"t"`
	Ref   *uint64        `json:"ref"`
	AID   *string        `json:"aid"`
	Items []ackFrameItem `json:"items"`
}

// ackFrameItem is one item of an ack frame. Its contents are checked as
// /relay/ack checks an item (decodeAckFrameItems), so that an invalid item
// is answered bad_ack_item with its index rather than bad_frame.
type ackFrameItem struct {
	ID     *uint64 `json:"id"`
	Handle *string `json:"handle"`
	DAck   *string `json:"dack"`
}

func (f *ackFrame) check() error {
	if err := required(f.Ref != nil, "ref"); err != nil {
		return err
	}
	if err := inRange(*f.Ref, "ref"); err != nil {
		return err
	}
	if err := validFrameAID(f.AID, "aid"); err != nil {
		return err
	}
	if err := required(f.Items != nil, "items"); err != nil {
		return err
	}
	// What the frame schema expresses is strict decoding (3.1.4, rev 5):
	// 1 to 1000 items, each with an id, handle and dack both or neither,
	// handle 16 bytes and dack 80 bytes. The item checks beyond it (an id
	// of 0) are bad_ack_item, item by item (decodeAckFrameItems).
	if len(f.Items) < 1 || len(f.Items) > MaxAckItems {
		return fmt.Errorf("%w: items holds 1 to %d items", errBadFrame, MaxAckItems)
	}
	for _, it := range f.Items {
		if it.ID == nil || (it.Handle == nil) != (it.DAck == nil) {
			return fmt.Errorf("%w: an item needs id, and handle and dack both or neither", errBadFrame)
		}
		if err := inRange(*it.ID, "id"); err != nil {
			return err
		}
		if it.Handle == nil {
			continue
		}
		if _, err := wire3.DecodeB64URLSize("handle", *it.Handle, seal.HandleLen); err != nil {
			return fmt.Errorf("%w: handle", errBadFrame)
		}
		if _, err := wire3.DecodeB64URLSize("dack", *it.DAck, seal.DAckLen); err != nil {
			return fmt.Errorf("%w: dack", errBadFrame)
		}
	}
	return nil
}

// decodeAckFrameItems checks the items of an ack frame as decodeAckItems
// checks those of /relay/ack (DLV-W-14): 1 to MaxAckItems of them, each
// with an id of 1 to 2^53-1, a handle of 16 bytes and a dack of 80 bytes
// together or neither. It returns them, or the index of the first item that
// is not one (MaxAckItems for a list that is too long, 0 for an empty one).
func decodeAckFrameItems(in []ackFrameItem) ([]AckItem, int) {
	if len(in) == 0 {
		return nil, 0
	}
	if len(in) > MaxAckItems {
		return nil, MaxAckItems
	}
	req := make([]RelayAckItem, len(in))
	for i, it := range in {
		if it.ID == nil || *it.ID == 0 || *it.ID > maxFrameUint {
			return nil, i
		}
		if (it.Handle == nil) != (it.DAck == nil) {
			return nil, i
		}
		id := int64(*it.ID)
		req[i].ID = &id
		if it.Handle != nil {
			if *it.Handle == "" || *it.DAck == "" {
				return nil, i
			}
			req[i].Handle, req[i].DAck = *it.Handle, *it.DAck
		}
	}
	return decodeAckItems(req)
}

// deferFrame leaves rows of aid in the mailbox (3.1.5).
type deferFrame struct {
	T   *string  `json:"t"`
	AID *string  `json:"aid"`
	IDs []uint64 `json:"ids"`
}

func (f *deferFrame) check() error {
	if err := validFrameAID(f.AID, "aid"); err != nil {
		return err
	}
	if len(f.IDs) < 1 || len(f.IDs) > MaxAckItems {
		return fmt.Errorf("%w: ids holds 1 to %d ids", errBadFrame, MaxAckItems)
	}
	// An id of 0 passes the schema (ws_frames.push) and is ignored: no row
	// with it is in flight.
	for _, id := range f.IDs {
		if id > maxFrameUint {
			return fmt.Errorf("%w: an id is at most 2^53-1", errBadFrame)
		}
	}
	return nil
}

// redoFrame asks for every row of aid above after again (3.1.5).
type redoFrame struct {
	T     *string `json:"t"`
	AID   *string `json:"aid"`
	After *uint64 `json:"after"`
}

func (f *redoFrame) check() error {
	if err := validFrameAID(f.AID, "aid"); err != nil {
		return err
	}
	if err := required(f.After != nil, "after"); err != nil {
		return err
	}
	return inRange(*f.After, "after")
}

// ---- node to hub, watch ----

// watchFrame names the versions of one row (3.2).
type watchFrame struct {
	T      *string          `json:"t"`
	Items  []watchFrameItem `json:"items"`
	ViaHub *string          `json:"via_hub"`
}

// watchFrameItem is one version of the row: its rid and handle.
type watchFrameItem struct {
	RID    *string `json:"rid"`
	Handle *string `json:"handle"`
}

// The shape of the items (1 to 64, each rid and handle base64url of 16
// bytes) is the frame's, as the registry defines it (ws_frames.watch): an
// item of another shape is bad_frame, not bad_status_query.
func (f *watchFrame) check() error {
	if err := required(f.Items != nil, "items"); err != nil {
		return err
	}
	if len(f.Items) < 1 || len(f.Items) > MaxStatusItems {
		return fmt.Errorf("%w: items holds 1 to %d items", errBadFrame, MaxStatusItems)
	}
	for _, it := range f.Items {
		if it.RID == nil || it.Handle == nil {
			return fmt.Errorf("%w: an item needs rid and handle", errBadFrame)
		}
		if _, err := wire3.DecodeB64URLSize("rid", *it.RID, RIDLen); err != nil {
			return fmt.Errorf("%w: rid", errBadFrame)
		}
		if _, err := wire3.DecodeB64URLSize("handle", *it.Handle, seal.HandleLen); err != nil {
			return fmt.Errorf("%w: handle", errBadFrame)
		}
	}
	if f.ViaHub != nil {
		return validFrameAID(f.ViaHub, "via_hub")
	}
	return nil
}

// gotFrame confirms done items (3.2, SR-16).
type gotFrame struct {
	T    *string  `json:"t"`
	RIDs []string `json:"rids"`
}

func (f *gotFrame) check() error {
	if len(f.RIDs) < 1 || len(f.RIDs) > MaxStatusItems {
		return fmt.Errorf("%w: rids holds 1 to %d rids", errBadFrame, MaxStatusItems)
	}
	for _, r := range f.RIDs {
		if _, err := wire3.DecodeB64URLSize("rid", r, RIDLen); err != nil {
			return fmt.Errorf("%w: rid", errBadFrame)
		}
	}
	return nil
}

// ---- hub to node ----

// helloFrame is the push channel's first frame (3.1.4).
type helloFrame struct {
	T         string `json:"t"`
	V         int    `json:"v"`
	Hub       string `json:"hub"`
	Nonce     string `json:"nonce"`
	TS        uint64 `json:"ts"`
	InlineMax int64  `json:"inline_max"`
	HB        int    `json:"hb"`
	RosterSeq uint64 `json:"roster_seq"`
}

// watchHelloFrame is the watch channel's first frame (3.2).
type watchHelloFrame struct {
	T   string `json:"t"`
	V   int    `json:"v"`
	Hub string `json:"hub"`
}

type subOKFrame struct {
	T           string `json:"t"`
	AID         string `json:"aid"`
	Pending     int64  `json:"pending"`
	Notice      string `json:"notice,omitempty"`
	NoticeError string `json:"notice_error,omitempty"`
}

type subErrFrame struct {
	T          string `json:"t"`
	AID        string `json:"aid"`
	Reason     string `json:"reason"`
	RetryAfter uint64 `json:"retry_after,omitempty"`
}

type mailFrame struct {
	T     string          `json:"t"`
	AID   string          `json:"aid"`
	Items []mailFrameItem `json:"items"`
	More  bool            `json:"more"`
}

type mailFrameItem struct {
	ID   int64  `json:"id"`
	At   uint64 `json:"at"`
	Size int64  `json:"size"`
	Env  string `json:"env,omitempty"`
}

type ackedFrame struct {
	T      string `json:"t"`
	AID    string `json:"aid"`
	Ref    uint64 `json:"ref"`
	Acked  int    `json:"acked"`
	Stored int    `json:"stored"`
}

type noticeFrame struct {
	T           string `json:"t"`
	AID         string `json:"aid"`
	Notice      string `json:"notice,omitempty"`
	NoticeError string `json:"notice_error,omitempty"`
}

type movedFrame struct {
	T   string `json:"t"`
	AID string `json:"aid"`
}

type byeFrame struct {
	T          string `json:"t"`
	Reason     string `json:"reason"`
	RetryAfter uint64 `json:"retry_after,omitempty"`
}

type errFrame struct {
	T      string  `json:"t"`
	Reason string  `json:"reason"`
	Ref    *uint64 `json:"ref,omitempty"`
	AID    string  `json:"aid,omitempty"`
	Item   *int    `json:"item,omitempty"`
}

// statusFrameItem is RelayStatusResult with the rid: the watch channel's
// status item.
type statusFrameItem struct {
	RID   string `json:"rid"`
	State string `json:"state"`
	DAck  string `json:"dack,omitempty"`
}

type watchStatusFrame struct {
	T     string            `json:"t"`
	Items []statusFrameItem `json:"items"`
}
