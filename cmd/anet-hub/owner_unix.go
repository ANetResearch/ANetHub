//go:build unix

package main

import (
	"os"
	"syscall"
)

// fileOwner is the owner of name; ok is false when it cannot be read.
func fileOwner(name string) (uid, gid int, ok bool) {
	st, err := os.Stat(name)
	if err != nil {
		return 0, 0, false
	}
	sys, isUnix := st.Sys().(*syscall.Stat_t)
	if !isUnix {
		return 0, 0, false
	}
	return int(sys.Uid), int(sys.Gid), true
}
