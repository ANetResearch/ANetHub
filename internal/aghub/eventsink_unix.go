//go:build unix

package aghub

import "syscall"

// sendDatagram sends msg to the Unix datagram socket at path without
// waiting: a socket created for the one send, MSG_DONTWAIT, no connect. A
// missing listener (ENOENT, ECONNREFUSED) or a full buffer (EAGAIN) is an
// error the caller counts as a drop.
func sendDatagram(path string, msg []byte) error {
	fd, err := syscall.Socket(syscall.AF_UNIX, syscall.SOCK_DGRAM, 0)
	if err != nil {
		return err
	}
	defer syscall.Close(fd)
	syscall.CloseOnExec(fd)
	if err := syscall.SetNonblock(fd, true); err != nil {
		return err
	}
	return syscall.Sendto(fd, msg, syscall.MSG_DONTWAIT, &syscall.SockaddrUnix{Name: path})
}
