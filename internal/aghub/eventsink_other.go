//go:build !unix

package aghub

// sendDatagram has no Unix datagram socket to send to on this platform:
// every event is dropped and counted.
func sendDatagram(string, []byte) error { return errNoEventSocket }
