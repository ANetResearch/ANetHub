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
	if err := c.load(); err != nil {
		return nil, err
	}
	return c, nil
}

func (c *Certs) load() error {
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
	pair.Leaf = leaf
	c.cur.Store(&pair)
	return nil
}

// Reload reads the files again. On an error the certificate in use stays.
func (c *Certs) Reload() error {
	if err := c.load(); err != nil {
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
