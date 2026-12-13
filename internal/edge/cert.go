package edge

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"sync/atomic"
	"time"
)

// Certs holds the hub's TLS certificate for the edge listener and QAD (D3,
// 4.3.4): the Let's Encrypt certificate certbot maintains for the hub name,
// copied to --edge-cert and --edge-key by the deploy hook. Reload reads the
// files again; a handshake after it presents the new certificate, while
// connections already established keep theirs.
type Certs struct {
	certFile, keyFile string
	cur               atomic.Pointer[tls.Certificate]
	reloads, failed   atomic.Int64
}

// LoadCerts reads the certificate and key files. It fails when they do not
// hold a matching pair.
func LoadCerts(certFile, keyFile string) (*Certs, error) {
	c := &Certs{certFile: certFile, keyFile: keyFile}
	if err := c.load(false); err != nil {
		return nil, err
	}
	return c, nil
}

// load reads the pair; with refuseExpired, a leaf already expired is
// refused and the certificate in use stays (a reload that would make things
// worse; review I-5).
func (c *Certs) load(refuseExpired bool) error {
	pair, err := tls.LoadX509KeyPair(c.certFile, c.keyFile)
	if err != nil {
		return fmt.Errorf("edge: load the TLS certificate: %w", err)
	}
	if len(pair.Certificate) == 0 {
		return errors.New("edge: the certificate file holds no certificate")
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return fmt.Errorf("edge: parse the TLS certificate: %w", err)
	}
	if refuseExpired && !time.Now().Before(leaf.NotAfter) {
		return fmt.Errorf("edge: the TLS certificate in %s expired at %s", c.certFile, leaf.NotAfter.UTC().Format(time.RFC3339))
	}
	pair.Leaf = leaf
	c.cur.Store(&pair)
	return nil
}

// Reload reads the files again. On an error, or when the new certificate
// has already expired, the certificate in use stays.
func (c *Certs) Reload() error {
	if err := c.load(true); err != nil {
		c.failed.Add(1)
		return err
	}
	c.reloads.Add(1)
	return nil
}

// GetCertificate is the tls.Config callback: the certificate loaded last.
func (c *Certs) GetCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	return c.cur.Load(), nil
}

// NotAfter is when the certificate in use expires.
func (c *Certs) NotAfter() time.Time {
	if p := c.cur.Load(); p != nil && p.Leaf != nil {
		return p.Leaf.NotAfter
	}
	return time.Time{}
}
