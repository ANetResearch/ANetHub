module github.com/ANetResearch/ANetHub

go 1.26.6

require (
	github.com/ANetResearch/ANetCore v0.17.1
	github.com/coder/websocket v1.8.14
	github.com/fxamacker/cbor/v2 v2.9.2
	github.com/tmc/go-iroh v0.6.1
	golang.org/x/term v0.48.0
	modernc.org/sqlite v1.56.0
)

require (
	github.com/dustin/go-humanize v1.0.1 // indirect
	github.com/google/uuid v1.6.0 // indirect
	github.com/mattn/go-isatty v0.0.24 // indirect
	github.com/mr-tron/base58 v1.3.0 // indirect
	github.com/ncruces/go-strftime v1.0.0 // indirect
	github.com/remyoudompheng/bigfft v0.0.0-20230129092748-24d4a6f8daec // indirect
	github.com/x448/float16 v0.8.4 // indirect
	golang.org/x/crypto v0.59.0 // indirect
	modernc.org/libc v1.74.4 // indirect
	modernc.org/mathutil v1.7.1 // indirect
	modernc.org/memory v1.11.0 // indirect
)

require (
	filippo.io/edwards25519 v1.2.0 // indirect
	github.com/bwesterb/go-ristretto v1.2.4 // indirect
	github.com/cloudflare/circl v1.6.5 // indirect
	github.com/ipfs/go-cid v0.6.2 // indirect
	github.com/klauspost/cpuid/v2 v2.3.0 // indirect
	github.com/minio/sha256-simd v1.0.1 // indirect
	github.com/multiformats/go-base32 v0.1.0 // indirect
	github.com/multiformats/go-base36 v0.2.0 // indirect
	github.com/multiformats/go-multibase v0.3.0 // indirect
	github.com/multiformats/go-multihash v0.2.3 // indirect
	github.com/multiformats/go-varint v0.1.0 // indirect
	github.com/quic-go/quic-go v0.66.0 // indirect
	github.com/spaolacci/murmur3 v1.1.0 // indirect
	golang.org/x/net v0.63.0 // indirect
	golang.org/x/sys v0.50.0 // indirect
	golang.org/x/text v0.44.0 // indirect
	lukechampine.com/blake3 v1.4.1 // indirect
)

// REMOVE BEFORE RELEASE (work package H3): go-iroh comes from a local,
// unpushed worktree of the fork's anet branch (0628fe2) plus the H3 QAD fix
// (branch wp/h3-qad, 7a58740) until github.com/ANetResearch/go-iroh exists;
// the release requires the fork's v0.6.1-anet.N tag instead (4.1.1).
replace github.com/tmc/go-iroh => ../go-iroh-h3
