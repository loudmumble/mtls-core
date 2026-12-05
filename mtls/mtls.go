// Package mtls builds drop-in mutual-TLS configs from PEM material. Both sides
// require the peer's certificate to chain to the shared CA, so identity is
// mutual and the channel is encrypted + integrity-protected. MinVersion is
// TLS 1.3, which on Go 1.24+ negotiates the X25519MLKEM768 hybrid key exchange
// — post-quantum confidentiality (defeats harvest-now-decrypt-later) for free.
//
// Usage:
//
//	srvCfg, _ := mtls.ServerConfig(certPEM, keyPEM, caPool); http.Server{TLSConfig: srvCfg}
//	cliCfg, _ := mtls.ClientConfig(certPEM, keyPEM, caPool, "peer-host")
//	&http.Client{Transport: &http.Transport{TLSClientConfig: cliCfg}}
package mtls

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"strings"
)

// Identity is the verified identity of a TLS peer, derived from its verified
// leaf certificate AFTER a successful mutual-TLS handshake. It is observed from
// the verified chain on the connection, never taken from the request body — so
// a caller cannot forge it without the corresponding private key. This is the
// basis of channel-binding: authorize on PeerIdentity (preferring URI or
// SPKIFingerprint over short Name when multiple trust domains or paths exist),
// not on self-reported names or shared tokens.
type Identity struct {
	// URI is the first URI SAN (e.g. spiffe://fleet/agent/athena) — the stable,
	// CA-issued identity. Empty when the certificate carries no URI SAN.
	URI string
	// URIs contains all URI SANs present on the verified peer certificate.
	URIs []string
	// Name is the short identity name: the last path segment of the first URI
	// SAN, or the certificate CommonName when there is no URI SAN. Note that
	// Name collapses URI trust domains and path prefixes; authorize on URI (or
	// SPKIFingerprint) whenever namespaces/roles must be distinguished.
	Name string
	// SPKIFingerprint is the hex SHA-256 of the peer's SubjectPublicKeyInfo —
	// stable across key-preserving renewals; used as the enrollment pin.
	SPKIFingerprint string
}

// PeerIdentity extracts the verified Identity from a completed mTLS handshake
// (e.g. (*http.Request).TLS). It requires a completed handshake with at least
// one verified certificate chain (VerifiedChains) and a non-empty identity
// (URI SAN or CommonName), so unverified peer certificates (e.g. from
// RequireAnyClientCert, RequestClientCert, or InsecureSkipVerify) fail closed.
func PeerIdentity(cs *tls.ConnectionState) (Identity, error) {
	if cs == nil || !cs.HandshakeComplete || len(cs.VerifiedChains) == 0 || len(cs.VerifiedChains[0]) == 0 {
		return Identity{}, errors.New("mtls: no verified peer certificate (connection is not authenticated mutual TLS)")
	}
	leaf := cs.VerifiedChains[0][0]
	id := Identity{}
	if len(leaf.URIs) > 0 {
		id.URIs = make([]string, len(leaf.URIs))
		for i, u := range leaf.URIs {
			id.URIs[i] = u.String()
		}
		id.URI = id.URIs[0]
		if seg := lastSegment(leaf.URIs[0].Path); seg != "" {
			id.Name = seg
		}
	}
	if id.Name == "" && strings.TrimSpace(leaf.Subject.CommonName) != "" {
		id.Name = leaf.Subject.CommonName
	}
	if id.URI == "" && id.Name == "" {
		return Identity{}, errors.New("mtls: verified peer certificate has no URI SAN or CommonName")
	}
	sum := sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
	id.SPKIFingerprint = hex.EncodeToString(sum[:])
	return id, nil
}

func lastSegment(path string) string {
	path = strings.Trim(path, "/")
	if path == "" {
		return ""
	}
	if i := strings.LastIndex(path, "/"); i >= 0 {
		return path[i+1:]
	}
	return path
}

// LoadCertPool parses one or more PEM-encoded CA certificates into an
// x509.CertPool, returning an error if no valid certificate was found.
func LoadCertPool(caPEM []byte) (*x509.CertPool, error) {
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return nil, errors.New("mtls: no valid CA certificates found in PEM")
	}
	return pool, nil
}

// ServerConfig returns a TLS 1.3 mutual-TLS config: it presents (certPEM,keyPEM)
// and REQUIRES + verifies the client's certificate against caPool.
func ServerConfig(certPEM, keyPEM []byte, caPool *x509.CertPool) (*tls.Config, error) {
	if caPool == nil {
		return nil, errors.New("mtls: nil CA pool")
	}
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, err
	}
	return &tls.Config{
		Certificates: []tls.Certificate{cert},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    caPool,
		MinVersion:   tls.VersionTLS13,
	}, nil
}

// ClientConfig returns a TLS 1.3 config that presents (certPEM,keyPEM) and
// verifies the server's certificate against caPool. serverName must match a SAN
// on the server's certificate.
func ClientConfig(certPEM, keyPEM []byte, caPool *x509.CertPool, serverName string) (*tls.Config, error) {
	if caPool == nil {
		return nil, errors.New("mtls: nil CA pool")
	}
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, err
	}
	return &tls.Config{
		Certificates: []tls.Certificate{cert},
		RootCAs:      caPool,
		ServerName:   serverName,
		MinVersion:   tls.VersionTLS13,
	}, nil
}
