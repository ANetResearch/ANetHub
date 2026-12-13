//go:build !unix

package edge

// fileLimit is unknown on this platform; the default total applies.
func fileLimit() (uint64, bool) { return 0, false }
