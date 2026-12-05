package mtls

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"math/big"
	"strings"
	"sync"
)

// RevocationList is a thread-safe set of revoked certificate serial numbers
// (populated from X.509 CRLs or direct serials) and/or revoked SPKI SHA-256
// fingerprints. Pass it to WithRevocation to enforce revocation during TLS
// handshakes.
type RevocationList struct {
	mu      sync.RWMutex
	serials map[string]struct{}
	spkis   map[string]struct{}
}

// NewRevocationList returns an empty, ready-to-use RevocationList.
func NewRevocationList() *RevocationList {
	return &RevocationList{
		serials: make(map[string]struct{}),
		spkis:   make(map[string]struct{}),
	}
}

// AddCRL merges all revoked serial numbers from a parsed, verified CRL into rl.
func (rl *RevocationList) AddCRL(crl *x509.RevocationList) error {
	if rl == nil {
		return errors.New("mtls: nil revocation list")
	}
	if crl == nil {
		return errors.New("mtls: nil CRL")
	}
	rl.mu.Lock()
	defer rl.mu.Unlock()
	if rl.serials == nil {
		rl.serials = make(map[string]struct{})
	}
	for _, entry := range crl.RevokedCertificateEntries {
		if entry.SerialNumber != nil && entry.SerialNumber.Sign() > 0 {
			rl.serials[entry.SerialNumber.Text(16)] = struct{}{}
		}
	}
	return nil
}

// RevokeSerial adds a certificate serial number to the revocation list.
func (rl *RevocationList) RevokeSerial(serial *big.Int) {
	if rl == nil || serial == nil || serial.Sign() <= 0 {
		return
	}
	rl.mu.Lock()
	defer rl.mu.Unlock()
	if rl.serials == nil {
		rl.serials = make(map[string]struct{})
	}
	rl.serials[serial.Text(16)] = struct{}{}
}

// RevokeSPKI adds a hex SHA-256 SubjectPublicKeyInfo fingerprint to the
// revocation list, revoking all certificates sharing that public key.
func (rl *RevocationList) RevokeSPKI(fingerprint string) {
	if rl == nil {
		return
	}
	fp := strings.ToLower(strings.TrimSpace(fingerprint))
	if fp == "" {
		return
	}
	rl.mu.Lock()
	defer rl.mu.Unlock()
	if rl.spkis == nil {
		rl.spkis = make(map[string]struct{})
	}
	rl.spkis[fp] = struct{}{}
}

// IsRevoked reports whether leaf is revoked by serial number or SPKI
// fingerprint. A nil certificate fails closed (returns true).
func (rl *RevocationList) IsRevoked(leaf *x509.Certificate) bool {
	if leaf == nil {
		return true
	}
	if rl == nil {
		return false
	}
	rl.mu.RLock()
	defer rl.mu.RUnlock()
	if leaf.SerialNumber != nil {
		if _, ok := rl.serials[leaf.SerialNumber.Text(16)]; ok {
			return true
		}
	}
	if len(rl.spkis) > 0 {
		sum := sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
		if _, ok := rl.spkis[hex.EncodeToString(sum[:])]; ok {
			return true
		}
	}
	return false
}
