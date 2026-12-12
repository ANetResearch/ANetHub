// Package fedkeys holds the federation public keys compiled into anet-hub
// (connectivity v2, 3.4.2; owner decision D8) and their key epoch (rev 4).
//
// A hub without a persisted federation key state verifies its first roster
// under these keys only. The federation key is generated on the owner's Mac
// (anet-hub roster keygen) and never leaves it; its public key is handed
// over and compiled here before the release that first carries a roster
// (9.2 step 0). A key is compiled only after the roster that promotes it
// has been published, never while it is a pending next_key, and every
// release after a key transition compiles only the new key and raises Epoch
// by one (3.4.2, pending keys rules 5 and 7).
package fedkeys

import (
	"crypto/ed25519"
	"encoding/base64"
	"fmt"
)

// Epoch is the key epoch of this binary. A hub whose persisted key state
// has a lower epoch discards that state and its held roster at start
// (fedroster.StartKeyState).
const Epoch uint64 = 0

// compiled are the production federation public keys, base64url without
// padding (at most fedroster.MaxCompiledKeys). Empty until the owner hands
// over the public key of the federation key (9.2 step 0, 9.4 item 1); a
// hub built from this list accepts no roster until then.
var compiled = []string{}

// Keys returns the compiled federation public keys: the production keys,
// and in a build with the tag netbench the bench's test key as well.
func Keys() []ed25519.PublicKey {
	out := make([]ed25519.PublicKey, 0, len(compiled)+len(extra))
	for _, s := range append(append([]string{}, compiled...), extra...) {
		k, err := decode(s)
		if err != nil {
			panic(fmt.Sprintf("fedkeys: compiled key %q: %v", s, err))
		}
		out = append(out, k)
	}
	return out
}

func decode(s string) (ed25519.PublicKey, error) {
	b, err := base64.RawURLEncoding.Strict().DecodeString(s)
	if err != nil {
		return nil, err
	}
	if len(b) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("%d bytes, not %d", len(b), ed25519.PublicKeySize)
	}
	return ed25519.PublicKey(b), nil
}
