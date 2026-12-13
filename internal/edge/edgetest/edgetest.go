// Package edgetest is the test support of the edge listener: a minimal
// relay protocol v3 client and test certificates. Only tests import it, so
// it is not part of the anet-hub binary.
package edgetest

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/coder/websocket"
	"lukechampine.com/blake3"

	"github.com/tmc/go-iroh/netaddr"
)

// The relay protocol's frame types (iroh-relay common.rs) that the client
// uses.
const (
	frameServerChallenge   = 0
	frameClientAuth        = 1
	frameServerConfirms    = 2
	frameServerDenies      = 3
	frameClientToRelay     = 4
	frameRelayToClient     = 6
	challengeLen           = 16
	domainSepChallengeV3   = "iroh-relay handshake v3 challenge signature"
	subprotocolV3          = "iroh-relay-v3"
	relayPath              = "relay"
	maxFrame               = 1 << 20
	defaultHandshakeExpiry = 10 * time.Second
)

// ErrDenied is a handshake the relay refused (ServerDeniesAuth or a close
// before the confirmation).
var ErrDenied = errors.New("edgetest: the relay refused the handshake")

// Options adjust a client's handshake for the negative tests.
type Options struct {
	// SignFor is the relay URL the client binds its signature to; empty
	// is the URL dialled.
	SignFor string
	// Subprotocol replaces "iroh-relay-v3".
	Subprotocol string
	// TLS is the client's TLS configuration (its RootCAs).
	TLS *tls.Config
	// QueueDepth is how many received datagrams the client holds that the
	// test has not taken (default 4096); further ones are dropped.
	QueueDepth int
	// LocalAddr is the source IP address of the connection (a loopback
	// address other than 127.0.0.1 stands for another host); empty is the
	// system's choice.
	LocalAddr string
}

// Client is one relay client. A goroutine reads its connection (a read
// whose context ends would close a WebSocket connection), so Recv may time
// out and be called again.
type Client struct {
	conn  *websocket.Conn
	Key   ed25519.PrivateKey
	in    chan datagram
	ended chan struct{}
	err   error
}

type datagram struct{ src, payload []byte }

// defaultQueueDepth is Options.QueueDepth's default.
const defaultQueueDepth = 4096

func newClient(conn *websocket.Conn, key ed25519.PrivateKey, depth int) *Client {
	if depth <= 0 {
		depth = defaultQueueDepth
	}
	c := &Client{conn: conn, Key: key, in: make(chan datagram, depth), ended: make(chan struct{})}
	go func() {
		defer close(c.ended)
		for {
			_, msg, err := conn.Read(context.Background())
			if err != nil {
				c.err = err
				return
			}
			if len(msg) >= 1+32+1 && msg[0] == frameRelayToClient {
				select {
				case c.in <- datagram{msg[1:33], msg[34:]}:
				default: // the test does not keep up: as a lost datagram
				}
			}
		}
	}()
	return c
}

// ID is the client's endpoint ID.
func (c *Client) ID() []byte { return c.Key.Public().(ed25519.PublicKey) }

// DialUnauthenticated upgrades a connection to the relay at relayURL and
// stops there: it reads the server's challenge and never answers, as a
// client that holds one of the relay's unauthenticated places would. Close
// ends it; Ended reports when the relay or the edge closed it.
func DialUnauthenticated(ctx context.Context, relayURL string, o Options) (*Client, error) {
	conn, err := upgrade(ctx, relayURL, o, subprotocolV3)
	if err != nil {
		return nil, err
	}
	return newClient(conn, nil, o.QueueDepth), nil
}

// upgrade opens the WebSocket of relayURL's relay path.
func upgrade(ctx context.Context, relayURL string, o Options, proto string) (*websocket.Conn, error) {
	dial := strings.Replace(strings.TrimSuffix(relayURL, "/"), "https://", "wss://", 1) + "/" + relayPath
	tr := &http.Transport{TLSClientConfig: o.TLS, ForceAttemptHTTP2: false}
	if o.LocalAddr != "" {
		d := &net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP(o.LocalAddr)}}
		tr.DialContext = d.DialContext
	}
	conn, _, err := websocket.Dial(ctx, dial, &websocket.DialOptions{HTTPClient: &http.Client{Transport: tr}, Subprotocols: []string{proto}})
	if err != nil {
		return nil, err
	}
	conn.SetReadLimit(maxFrame)
	return conn, nil
}

// Dial connects to the relay at relayURL (https://host:port/) as key and
// completes the protocol v3 handshake.
func Dial(ctx context.Context, relayURL string, key ed25519.PrivateKey, o Options) (*Client, error) {
	u, err := netaddr.ParseRelayURL(relayURL)
	if err != nil {
		return nil, err
	}
	signFor := u
	if o.SignFor != "" {
		if signFor, err = netaddr.ParseRelayURL(o.SignFor); err != nil {
			return nil, err
		}
	}
	canonical, ok := signFor.SignatureCanonical()
	if !ok {
		return nil, fmt.Errorf("edgetest: no canonical form of %s", signFor)
	}
	proto := o.Subprotocol
	if proto == "" {
		proto = subprotocolV3
	}
	conn, err := upgrade(ctx, relayURL, o, proto)
	if err != nil {
		return nil, err
	}
	if conn.Subprotocol() != subprotocolV3 {
		conn.Close(websocket.StatusProtocolError, "")
		return nil, fmt.Errorf("%w: subprotocol %q", ErrDenied, conn.Subprotocol())
	}
	hctx, cancel := context.WithTimeout(ctx, defaultHandshakeExpiry)
	defer cancel()
	_, msg, err := conn.Read(hctx)
	if err != nil {
		conn.CloseNow()
		return nil, fmt.Errorf("%w: %v", ErrDenied, err)
	}
	if len(msg) != 1+challengeLen || msg[0] != frameServerChallenge {
		conn.CloseNow()
		return nil, fmt.Errorf("edgetest: unexpected first frame %x", msg)
	}
	material := append(append([]byte(nil), msg[1:]...), canonical...)
	var toSign [32]byte
	blake3.DeriveKey(toSign[:], domainSepChallengeV3, material)
	sig := ed25519.Sign(key, toSign[:])
	auth := append([]byte{frameClientAuth}, key.Public().(ed25519.PublicKey)...)
	auth = append(auth, byte(len(sig)))
	auth = append(auth, sig...)
	if err := conn.Write(hctx, websocket.MessageBinary, auth); err != nil {
		conn.CloseNow()
		return nil, err
	}
	_, msg, err = conn.Read(hctx)
	if err != nil {
		conn.CloseNow()
		return nil, fmt.Errorf("%w: %v", ErrDenied, err)
	}
	switch {
	case len(msg) >= 1 && msg[0] == frameServerConfirms:
		return newClient(conn, key, o.QueueDepth), nil
	case len(msg) >= 1 && msg[0] == frameServerDenies:
		conn.CloseNow()
		return nil, ErrDenied
	}
	conn.CloseNow()
	return nil, fmt.Errorf("edgetest: unexpected frame %x", msg)
}

// Send relays payload to the endpoint dst.
func (c *Client) Send(ctx context.Context, dst, payload []byte) error {
	b := make([]byte, 0, 2+len(dst)+len(payload))
	b = append(b, frameClientToRelay)
	b = append(b, dst...)
	b = append(b, 0) // ECN: not ECT
	b = append(b, payload...)
	return c.conn.Write(ctx, websocket.MessageBinary, b)
}

// Recv returns the next datagram relayed to the client, and its source
// endpoint; other frames are skipped. It fails when ctx ends first or the
// connection has ended.
func (c *Client) Recv(ctx context.Context) (src, payload []byte, err error) {
	select {
	case d := <-c.in:
		return d.src, d.payload, nil
	default:
	}
	select {
	case d := <-c.in:
		return d.src, d.payload, nil
	case <-c.ended:
		return nil, nil, fmt.Errorf("edgetest: the connection ended: %w", c.err)
	case <-ctx.Done():
		return nil, nil, ctx.Err()
	}
}

// Ended is closed when the relay ended the connection.
func (c *Client) Ended() <-chan struct{} { return c.ended }

// Close ends the client's connection.
func (c *Client) Close() { c.conn.CloseNow() }

// CA is a test certificate authority.
type CA struct {
	Cert *x509.Certificate
	key  *ecdsa.PrivateKey
	PEM  []byte
}

// NewCA makes a test certificate authority.
func NewCA() (*CA, error) {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "anet-hub edge test CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		return nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	return &CA{Cert: cert, key: k, PEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})}, nil
}

// Pool is a certificate pool holding only the CA.
func (ca *CA) Pool() *x509.CertPool {
	p := x509.NewCertPool()
	p.AddCert(ca.Cert)
	return p
}

// WriteLeaf writes a certificate for the loopback addresses, with serial,
// and its key to dir/fullchain.pem and dir/privkey.pem (the names of 9.3),
// replacing what is there.
func (ca *CA) WriteLeaf(dir string, serial int64) (certFile, keyFile string, err error) {
	return ca.WriteLeafUntil(dir, serial, time.Now().Add(24*time.Hour))
}

// WriteLeafUntil is WriteLeaf with the certificate's expiry.
func (ca *CA) WriteLeafUntil(dir string, serial int64, notAfter time.Time) (certFile, keyFile string, err error) {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return "", "", err
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(serial),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:    notAfter.Add(-25 * time.Hour),
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.IPv4(127, 0, 0, 1), net.IPv6loopback},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.Cert, &k.PublicKey, ca.key)
	if err != nil {
		return "", "", err
	}
	kd, err := x509.MarshalECPrivateKey(k)
	if err != nil {
		return "", "", err
	}
	certFile, keyFile = filepath.Join(dir, "fullchain.pem"), filepath.Join(dir, "privkey.pem")
	chain := append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), ca.PEM...)
	if err := writeAtomic(certFile, chain); err != nil {
		return "", "", err
	}
	if err := writeAtomic(keyFile, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kd})); err != nil {
		return "", "", err
	}
	return certFile, keyFile, nil
}

func writeAtomic(path string, b []byte) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
