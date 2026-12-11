package mtls

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"math/big"
	"strings"
	"sync"
	"time"
)

// RevocationList is a thread-safe set of revoked certificates populated from
// issuer-scoped X.509 CRLs (AddCRL), cross-issuer serial numbers
// (RevokeSerial), and/or SPKI SHA-256 fingerprints (RevokeSPKI). Pass it to
// WithRevocation to enforce revocation during TLS handshakes.
type RevocationList struct {
	mu            sync.RWMutex
	issuerSerials map[string]map[string]struct{} // RawIssuer -> serial hex -> {}
	issuerCRLNum  map[string]*big.Int            // RawIssuer -> highest CRL number seen
	serials       map[string]struct{}            // cross-issuer RevokeSerial entries
	spkis         map[string]struct{}
}

// NewRevocationList returns an empty, ready-to-use RevocationList.
func NewRevocationList() *RevocationList {
	return &RevocationList{
		issuerSerials: make(map[string]map[string]struct{}),
		issuerCRLNum:  make(map[string]*big.Int),
		serials:       make(map[string]struct{}),
		spkis:         make(map[string]struct{}),
	}
}

func issuerBucketKey(rawIssuer, keyID []byte) string {
	return hex.EncodeToString(rawIssuer) + ":" + hex.EncodeToString(keyID)
}

// AddCRL merges all revoked serial numbers from a parsed, verified CRL into rl,
// scoped to both the CRL's issuer subject (crl.RawIssuer) and issuing key
// (crl.AuthorityKeyId). It rejects expired CRLs and CRLs whose CRL number is
// not strictly greater than a previously loaded CRL from the same issuer key.
func (rl *RevocationList) AddCRL(crl *x509.RevocationList) error {
	if rl == nil {
		return errors.New("mtls: nil revocation list")
	}
	if crl == nil {
		return errors.New("mtls: nil CRL")
	}
	if len(crl.RawIssuer) == 0 {
		return errors.New("mtls: CRL has empty issuer")
	}
	if !crl.NextUpdate.IsZero() && time.Now().After(crl.NextUpdate) {
		return errors.New("mtls: CRL is expired")
	}
	issuerKey := issuerBucketKey(crl.RawIssuer, crl.AuthorityKeyId)

	rl.mu.Lock()
	defer rl.mu.Unlock()
	if rl.issuerSerials == nil {
		rl.issuerSerials = make(map[string]map[string]struct{})
	}
	if rl.issuerCRLNum == nil {
		rl.issuerCRLNum = make(map[string]*big.Int)
	}
	if crl.Number != nil {
		if prev := rl.issuerCRLNum[issuerKey]; prev != nil && crl.Number.Cmp(prev) <= 0 {
			return errors.New("mtls: stale CRL (number is not newer than previously loaded CRL)")
		}
	}
	bucket := rl.issuerSerials[issuerKey]
	if bucket == nil {
		bucket = make(map[string]struct{})
		rl.issuerSerials[issuerKey] = bucket
	}
	for _, entry := range crl.RevokedCertificateEntries {
		if entry.SerialNumber != nil && entry.SerialNumber.Sign() > 0 {
			bucket[entry.SerialNumber.Text(16)] = struct{}{}
		}
	}
	if crl.Number != nil {
		rl.issuerCRLNum[issuerKey] = new(big.Int).Set(crl.Number)
	}
	return nil
}

// RevokeSerial adds a certificate serial number to the revocation list across
// all issuers.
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

// IsRevoked reports whether leaf is revoked by issuer-and-key-scoped CRL entry,
// cross-issuer serial number, or SPKI fingerprint. A nil certificate fails
// closed (returns true).
func (rl *RevocationList) IsRevoked(leaf *x509.Certificate) bool {
	if leaf == nil {
		return true
	}
	return rl.isRevokedWithIssuer(leaf, leaf.RawIssuer, leaf.AuthorityKeyId)
}

func (rl *RevocationList) isRevokedWithIssuer(leaf *x509.Certificate, issuerRaw, issuerKeyID []byte) bool {
	if leaf == nil {
		return true
	}
	if rl == nil {
		return false
	}
	if len(issuerRaw) == 0 {
		issuerRaw = leaf.RawIssuer
	}
	if len(issuerKeyID) == 0 {
		issuerKeyID = leaf.AuthorityKeyId
	}
	rl.mu.RLock()
	defer rl.mu.RUnlock()
	if leaf.SerialNumber != nil {
		serialHex := leaf.SerialNumber.Text(16)
		if _, ok := rl.serials[serialHex]; ok {
			return true
		}
		if bucket := rl.issuerSerials[issuerBucketKey(issuerRaw, issuerKeyID)]; bucket != nil {
			if _, ok := bucket[serialHex]; ok {
				return true
			}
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
