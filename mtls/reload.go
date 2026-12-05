package mtls

import (
	"crypto/tls"
	"errors"
	"sync"
)

// CertReloader holds a TLS certificate loaded from disk and supports safe,
// zero-downtime hot-reloading via Reload. If Reload fails (e.g. a file is
// unreadable or corrupt), the previously loaded certificate remains active.
type CertReloader struct {
	certPath string
	keyPath  string

	mu   sync.RWMutex
	cert tls.Certificate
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

// Reload re-reads the certificate and key files from disk and atomically swaps
// the active certificate only if loading and key-pair validation succeed.
func (r *CertReloader) Reload() error {
	if r == nil {
		return errors.New("mtls: nil cert reloader")
	}
	cert, err := tls.LoadX509KeyPair(r.certPath, r.keyPath)
	if err != nil {
		return err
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
func (r *CertReloader) GetClientCertificate(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
	if r == nil {
		return nil, errors.New("mtls: nil cert reloader")
	}
	r.mu.RLock()
	cert := r.cert
	r.mu.RUnlock()
	return &cert, nil
}
