//go:build netbench

package fedkeys

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
)

// NetbenchLabel names the federation test key of the bench (connectivity
// v2, 8.3): its Ed25519 seed is SHA-256 of this label, so the bench can
// sign test rosters. It is compiled only into a build with the tag
// netbench, never into a release.
const NetbenchLabel = "anet-netbench/federation/1"

// NetbenchKey is the private key of the bench's test federation key.
func NetbenchKey() ed25519.PrivateKey {
	seed := sha256.Sum256([]byte(NetbenchLabel))
	return ed25519.NewKeyFromSeed(seed[:])
}

var extra = []string{base64.RawURLEncoding.EncodeToString(NetbenchKey().Public().(ed25519.PublicKey))}
