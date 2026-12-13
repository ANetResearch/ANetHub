package aghub

import (
	"sync"
)

// The mailbox bus (connectivity v2, 3.1.9).
//
// The push channel, the long poll and the watch channel learn of mailbox
// changes from it rather than by asking the database in a loop:
//
//   - RelayEnqueue (a local send, a forward from a peer hub, a standby row)
//     publishes (aid, id, size) once its transaction has committed;
//   - RelayAck, StoreDAcks and the two expiry sweeps publish the rid of
//     every row they deleted (gone) once theirs has;
//   - NoticeFor publishes the witness notice it has just signed, so that a
//     push subscription carries it on (3.1.5).
//
// Everything is in this process's memory, and a publication never waits for
// a listener: a listener records what it was told under its own lock and
// wakes its owner with a non-blocking send on a channel of one. What a
// listener keeps is bounded by what it listens to (the newest id per
// subscribed AID, the rids of one watched row), so the bus never holds a
// queue that a slow consumer could grow, and a slow consumer never delays
// the writer that published. The database stays the one source of truth: a
// listener that wakes reads the mailbox again, so a coalesced or lost
// wake-up costs latency, never a message.
//
// Nothing here is logged, and nothing is kept once the last listener of an
// AID or rid is gone.

// aidListener is told about one AID's mailbox: a new row, a new witness
// notice. Both calls must return at once.
type aidListener interface {
	busMail(aid string, id int64)
	busNotice(aid string, notice []byte)
}

// ridListener is told that the mailbox row with a rid it watches has left
// the mailbox (acked or expired). It must return at once.
type ridListener interface {
	busGone(rid [RIDLen]byte, from string)
}

// mailBus is the bus of one store.
type mailBus struct {
	mu   sync.RWMutex
	aids map[string]map[aidListener]struct{}
	rids map[[RIDLen]byte]map[ridListener]struct{}
	// sink, when set, is called with the recipient of every committed
	// enqueue (the event sink, eventsink.go). It must return at once.
	sink func(aid string)
}

func newMailBus() *mailBus {
	return &mailBus{aids: map[string]map[aidListener]struct{}{}, rids: map[[RIDLen]byte]map[ridListener]struct{}{}}
}

// setSink installs the function told about every committed enqueue.
func (b *mailBus) setSink(f func(aid string)) {
	b.mu.Lock()
	b.sink = f
	b.mu.Unlock()
}

// listenAID adds l as a listener of aid's mailbox.
func (b *mailBus) listenAID(aid string, l aidListener) {
	b.mu.Lock()
	defer b.mu.Unlock()
	set := b.aids[aid]
	if set == nil {
		set = map[aidListener]struct{}{}
		b.aids[aid] = set
	}
	set[l] = struct{}{}
}

// unlistenAID removes l as a listener of aid's mailbox.
func (b *mailBus) unlistenAID(aid string, l aidListener) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if set := b.aids[aid]; set != nil {
		delete(set, l)
		if len(set) == 0 {
			delete(b.aids, aid)
		}
	}
}

// listenRID adds l as a listener of the row with rid.
func (b *mailBus) listenRID(rid [RIDLen]byte, l ridListener) {
	b.mu.Lock()
	defer b.mu.Unlock()
	set := b.rids[rid]
	if set == nil {
		set = map[ridListener]struct{}{}
		b.rids[rid] = set
	}
	set[l] = struct{}{}
}

// unlistenRID removes l as a listener of the row with rid.
func (b *mailBus) unlistenRID(rid [RIDLen]byte, l ridListener) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if set := b.rids[rid]; set != nil {
		delete(set, l)
		if len(set) == 0 {
			delete(b.rids, rid)
		}
	}
}

// publishMail tells aid's listeners, and the event sink, that the row id
// was committed to aid's mailbox.
func (b *mailBus) publishMail(aid string, id int64) {
	b.mu.RLock()
	defer b.mu.RUnlock()
	for l := range b.aids[aid] {
		l.busMail(aid, id)
	}
	if b.sink != nil {
		b.sink(aid)
	}
}

// publishNotice tells aid's listeners that this hub signed a new witness
// notice for aid.
func (b *mailBus) publishNotice(aid string, notice []byte) {
	b.mu.RLock()
	defer b.mu.RUnlock()
	for l := range b.aids[aid] {
		l.busNotice(aid, notice)
	}
}

// publishGone tells the listeners of each rid that its row left this
// hub's mailbox. A rid of another length than RIDLen is skipped.
func (b *mailBus) publishGone(rids [][]byte) { b.publishGoneFrom("", rids) }

// publishGoneFrom tells the listeners of each rid that its row left the
// mailbox of from: a peer hub's AID for the gone frames of its event
// channel, "" for this hub's own mailbox.
func (b *mailBus) publishGoneFrom(from string, rids [][]byte) {
	if len(rids) == 0 {
		return
	}
	b.mu.RLock()
	defer b.mu.RUnlock()
	if len(b.rids) == 0 {
		return
	}
	for _, r := range rids {
		if len(r) != RIDLen {
			continue
		}
		key := [RIDLen]byte(r)
		for l := range b.rids[key] {
			l.busGone(key, from)
		}
	}
}

// listeners counts the AIDs and rids listened to, for tests.
func (b *mailBus) listeners() (aids, rids int) {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return len(b.aids), len(b.rids)
}
