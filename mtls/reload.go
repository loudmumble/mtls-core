package mtls

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"sync"
	"time"
)

// CertReloader holds a TLS certificate loaded from disk and supports safe,
// zero-downtime hot-reloading via Reload. If Reload fails (e.g. a file is
// unreadable, corrupt, expired, or not yet valid), the previously loaded
// certificate remains active.
type CertReloader struct {
	certPath string
	keyPath  string

	reloadMu sync.Mutex // serializes file load + validation + publish
	mu       sync.RWMutex
	cert     tls.Certificate
}

// NewCertReloader loads the initial certificate and private key from disk and
// returns a CertReloader for use with DynamicServerConfig / DynamicClientConfig.
func NewCertReloader(certPath, keyPath string) (*CertReloader, error) {
	if certPath == "" || keyPath == "" {
		return nil, errors.New("mtls: cert and key paths are required")
	}
	r := &CertReloader{certPath: certPath, keyPath: keyPath}
	if err := r.Reload(); err != nil {
		return nil, err
	}
	return r, nil
}

// Reload re-reads the certificate and key files from disk, validates that the
// leaf certificate is currently within its validity window, and atomically
// swaps the active certificate only if all checks succeed.
func (r *CertReloader) Reload() error {
	if r == nil {
		return errors.New("mtls: nil cert reloader")
	}
	r.reloadMu.Lock()
	defer r.reloadMu.Unlock()

	cert, err := tls.LoadX509KeyPair(r.certPath, r.keyPath)
	if err != nil {
		return err
	}
	leaf := cert.Leaf
	if leaf == nil {
		if len(cert.Certificate) == 0 {
			return errors.New("mtls: loaded key pair contains no certificate")
		}
		leaf, err = x509.ParseCertificate(cert.Certificate[0])
		if err != nil {
			return fmt.Errorf("mtls: parse leaf certificate: %w", err)
		}
		cert.Leaf = leaf
	}
	now := time.Now()
	if now.Before(leaf.NotBefore) {
		return errors.New("mtls: leaf certificate is not yet valid")
	}
	if now.After(leaf.NotAfter) {
		return errors.New("mtls: leaf certificate is expired")
	}

	r.mu.Lock()
	r.cert = cert
	r.mu.Unlock()
	return nil
}

// GetCertificate implements tls.Config.GetCertificate for servers.
func (r *CertReloader) GetCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	if r == nil {
		return nil, errors.New("mtls: nil cert reloader")
	}
	r.mu.RLock()
	cert := r.cert
	r.mu.RUnlock()
	return &cert, nil
}

// GetClientCertificate implements tls.Config.GetClientCertificate for clients.
// If cri is non-nil and does not accept the active certificate, it returns an
// empty certificate without error per crypto/tls conventions.
func (r *CertReloader) GetClientCertificate(cri *tls.CertificateRequestInfo) (*tls.Certificate, error) {
	if r == nil {
		return nil, errors.New("mtls: nil cert reloader")
	}
	r.mu.RLock()
	cert := r.cert
	r.mu.RUnlock()
	if cri != nil && cri.SupportsCertificate(&cert) != nil {
		return &tls.Certificate{}, nil
	}
	return &cert, nil
}
