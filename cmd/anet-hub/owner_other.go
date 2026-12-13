//go:build !unix

package main

// fileOwner is the owner of name: unknown on this platform.
func fileOwner(string) (uid, gid int, ok bool) { return 0, 0, false }
