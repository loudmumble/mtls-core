// Package certgen provides a private certificate authority and leaf-certificate
// issuance for mutual TLS, using the Go standard library only (no external
// dependencies). It is the crypto core of mTLS-core: bootstrap one CA, issue a
// cert per service, and every service mutually authenticates against the shared
// CA. Pattern adapted from a proven in-house implementation (Burrow's certgen).
package certgen

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// CA is a certificate authority: its certificate (the trust root) and key.
type CA struct {
	Cert    *x509.Certificate
	Key     *ecdsa.PrivateKey
	CertPEM []byte
}

// IssueOptions configures leaf certificate issuance via CA.IssueWithOptions.
type IssueOptions struct {
	CommonName  string
	DNSNames    []string
	IPAddresses []net.IP
	URIs        []*url.URL
	Validity    time.Duration
	// ExtKeyUsage sets the certificate's extended key usages. When empty,
	// defaults to both ExtKeyUsageServerAuth and ExtKeyUsageClientAuth.
	ExtKeyUsage []x509.ExtKeyUsage
}

func serialNumber() (*big.Int, error) {
	// RFC 5280 §4.1.2.2 requires a strictly positive integer up to 20 octets.
	// Sample uniformly from [1, 2^128 - 1].
	max := new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 128), big.NewInt(1))
	n, err := rand.Int(rand.Reader, max)
	if err != nil {
		return nil, err
	}
	return n.Add(n, big.NewInt(1)), nil
}

func pemBlock(typ string, der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der})
}

// NewCA creates a new self-signed CA (ECDSA P-256) valid for `validity`.
func NewCA(org string, validity time.Duration) (*CA, error) {
	org = strings.TrimSpace(org)
	if org == "" {
		return nil, errors.New("certgen: organization name is required")
	}
	if validity <= 0 {
		return nil, errors.New("certgen: CA validity must be positive")
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("ca key: %w", err)
	}
	sn, err := serialNumber()
	if err != nil {
		return nil, err
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber:          sn,
		Subject:               pkix.Name{Organization: []string{org}, CommonName: org + " CA"},
		NotBefore:             now.Add(-time.Minute),
		NotAfter:              now.Add(validity),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLenZero:        true, // issues leaf certs only, no sub-CAs
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, fmt.Errorf("create ca cert: %w", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	return &CA{Cert: cert, Key: key, CertPEM: pemBlock("CERTIFICATE", der)}, nil
}

// LoadCA parses and validates a CA from PEM certificate + private key.
// It verifies that the certificate is a non-expired CA with KeyUsageCertSign
// and that the private key matches the certificate's public key.
func LoadCA(certPEM, keyPEM []byte) (*CA, error) {
	cb, _ := pem.Decode(certPEM)
	if cb == nil || cb.Type != "CERTIFICATE" {
		return nil, errors.New("invalid CA certificate PEM")
	}
	cert, err := x509.ParseCertificate(cb.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse CA cert: %w", err)
	}
	if !cert.IsCA || cert.KeyUsage&x509.KeyUsageCertSign == 0 {
		return nil, errors.New("certificate is not a CA with cert-signing key usage")
	}
	if time.Now().After(cert.NotAfter) {
		return nil, errors.New("CA certificate is expired")
	}
	kb, _ := pem.Decode(keyPEM)
	if kb == nil {
		return nil, errors.New("invalid CA key PEM")
	}
	var key *ecdsa.PrivateKey
	switch kb.Type {
	case "PRIVATE KEY":
		k, err := x509.ParsePKCS8PrivateKey(kb.Bytes)
		if err != nil {
			return nil, fmt.Errorf("parse CA key: %w", err)
		}
		var ok bool
		key, ok = k.(*ecdsa.PrivateKey)
		if !ok {
			return nil, errors.New("CA key is not ECDSA")
		}
	case "EC PRIVATE KEY":
		k, err := x509.ParseECPrivateKey(kb.Bytes)
		if err != nil {
			return nil, fmt.Errorf("parse CA key: %w", err)
		}
		key = k
	default:
		return nil, fmt.Errorf("unsupported CA key PEM type %q", kb.Type)
	}
	if !key.PublicKey.Equal(cert.PublicKey) {
		return nil, errors.New("CA private key does not match certificate public key")
	}
	return &CA{Cert: cert, Key: key, CertPEM: pemBlock("CERTIFICATE", cert.Raw)}, nil
}

// Pool returns a cert pool containing the CA — the trust root for verifying peers.
func (ca *CA) Pool() *x509.CertPool {
	pool := x509.NewCertPool()
	if ca != nil && ca.Cert != nil {
		pool.AddCert(ca.Cert)
	}
	return pool
}

// PEM returns the CA certificate and private key as PEM bytes.
func (ca *CA) PEM() (certPEM, keyPEM []byte, err error) {
	if ca == nil || ca.Cert == nil || ca.Key == nil {
		return nil, nil, errors.New("certgen: uninitialized CA")
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(ca.Key)
	if err != nil {
		return nil, nil, err
	}
	certOut := ca.CertPEM
	if len(certOut) == 0 {
		certOut = pemBlock("CERTIFICATE", ca.Cert.Raw)
	}
	return certOut, pemBlock("PRIVATE KEY", keyDER), nil
}

// Issue creates a leaf certificate signed by the CA, valid for BOTH server and
// client auth (every fleet service is both). cn is the CommonName; dnsNames and
// ips are the Subject Alternative Names the cert is valid for.
func (ca *CA) Issue(cn string, dnsNames []string, ips []net.IP, validity time.Duration) (certPEM, keyPEM []byte, err error) {
	return ca.IssueURI(cn, dnsNames, ips, nil, validity)
}

// IssueURI is Issue with URI Subject Alternative Names, used to carry a stable,
// CA-issued workload identity (e.g. spiffe://<trust-domain>/agent/<name>). The
// URI SAN is authoritative because only the CA can sign it; consumers read it
// back via mtls.PeerIdentity. uris may be nil (equivalent to Issue).
func (ca *CA) IssueURI(cn string, dnsNames []string, ips []net.IP, uris []*url.URL, validity time.Duration) (certPEM, keyPEM []byte, err error) {
	return ca.IssueWithOptions(IssueOptions{
		CommonName:  cn,
		DNSNames:    dnsNames,
		IPAddresses: ips,
		URIs:        uris,
		Validity:    validity,
	})
}

// IssueWithOptions creates a leaf certificate signed by the CA using opts.
// Leaf certificates use ECDSA P-256 with KeyUsageDigitalSignature (RFC 5480)
// and BasicConstraintsValid=true, IsCA=false.
func (ca *CA) IssueWithOptions(opts IssueOptions) (certPEM, keyPEM []byte, err error) {
	if ca == nil || ca.Cert == nil || ca.Key == nil {
		return nil, nil, errors.New("certgen: uninitialized CA")
	}
	if opts.Validity <= 0 {
		return nil, nil, errors.New("certgen: leaf validity must be positive")
	}
	now := time.Now()
	if now.After(ca.Cert.NotAfter) {
		return nil, nil, errors.New("certgen: CA certificate is expired")
	}
	notAfter := now.Add(opts.Validity)
	if notAfter.After(ca.Cert.NotAfter) {
		if notAfter.Sub(ca.Cert.NotAfter) > time.Second {
			return nil, nil, errors.New("certgen: leaf validity exceeds CA expiration")
		}
		notAfter = ca.Cert.NotAfter
	}
	for _, d := range opts.DNSNames {
		if strings.TrimSpace(d) == "" {
			return nil, nil, errors.New("certgen: empty DNS SAN")
		}
	}
	for _, ip := range opts.IPAddresses {
		if len(ip) == 0 {
			return nil, nil, errors.New("certgen: empty IP SAN")
		}
		if ip.To16() == nil {
			return nil, nil, errors.New("certgen: invalid IP SAN")
		}
	}
	for _, u := range opts.URIs {
		if u == nil || u.Scheme == "" {
			return nil, nil, errors.New("certgen: invalid URI SAN (nil or missing scheme)")
		}
	}
	extKeyUsage := opts.ExtKeyUsage
	if len(extKeyUsage) == 0 {
		extKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}
	}

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	sn, err := serialNumber()
	if err != nil {
		return nil, nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber:          sn,
		Subject:               pkix.Name{CommonName: opts.CommonName},
		NotBefore:             now.Add(-time.Minute),
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           extKeyUsage,
		BasicConstraintsValid: true,
		IsCA:                  false,
		DNSNames:              opts.DNSNames,
		IPAddresses:           opts.IPAddresses,
		URIs:                  opts.URIs,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.Cert, &key.PublicKey, ca.Key)
	if err != nil {
		return nil, nil, fmt.Errorf("sign leaf cert: %w", err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, nil, err
	}
	return pemBlock("CERTIFICATE", der), pemBlock("PRIVATE KEY", keyDER), nil
}

// Fingerprint returns the SHA-256 hex of a PEM X.509 certificate (for pinning/audit).
func Fingerprint(certPEM []byte) (string, error) {
	b, _ := pem.Decode(certPEM)
	if b == nil || b.Type != "CERTIFICATE" {
		return "", errors.New("invalid certificate PEM")
	}
	cert, err := x509.ParseCertificate(b.Bytes)
	if err != nil {
		return "", fmt.Errorf("parse certificate: %w", err)
	}
	sum := sha256.Sum256(cert.Raw)
	return hex.EncodeToString(sum[:]), nil
}

// WriteFile atomically writes data to path with 0600 perms, creating parent
// dirs (0700). Using a temp file + rename ensures 0600 permissions even when
// replacing an existing file with looser perms, avoids following symlinks at
// path, and prevents partial writes on failure.
func WriteFile(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".mtls-tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	success := false
	defer func() {
		if !success {
			_ = os.Remove(tmpName)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	success = true
	return nil
}
