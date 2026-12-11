package certgen

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

func TestCAIssueAndReload(t *testing.T) {
	ca, err := NewCA("test-fleet", 2*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if ca.Cert.SerialNumber.Sign() <= 0 {
		t.Fatalf("CA serial number must be positive, got %v", ca.Cert.SerialNumber)
	}

	certPEM, keyPEM, err := ca.Issue("svc", []string{"localhost"}, []net.IP{net.IPv4(127, 0, 0, 1)}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if len(certPEM) == 0 || len(keyPEM) == 0 {
		t.Fatal("issued empty PEM")
	}

	// Verify X.509 leaf profile (RFC 5480 ECDSA KeyUsage + BasicConstraints).
	block, _ := pem.Decode(certPEM)
	if block == nil {
		t.Fatal("failed to decode leaf cert PEM")
	}
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatalf("parse leaf cert: %v", err)
	}
	if leaf.SerialNumber.Sign() <= 0 {
		t.Fatalf("leaf serial number must be positive, got %v", leaf.SerialNumber)
	}
	if leaf.KeyUsage != x509.KeyUsageDigitalSignature {
		t.Fatalf("leaf KeyUsage = %v, want KeyUsageDigitalSignature only", leaf.KeyUsage)
	}
	if !leaf.BasicConstraintsValid || leaf.IsCA {
		t.Fatalf("leaf BasicConstraintsValid=%v IsCA=%v, want true/false", leaf.BasicConstraintsValid, leaf.IsCA)
	}
	if leaf.NotAfter.After(ca.Cert.NotAfter) {
		t.Fatalf("leaf NotAfter (%v) exceeds CA NotAfter (%v)", leaf.NotAfter, ca.Cert.NotAfter)
	}

	// CA round-trips through PEM (PKCS#8) and SEC1 EC PRIVATE KEY.
	cp, kp, err := ca.PEM()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := LoadCA(cp, kp); err != nil {
		t.Fatalf("LoadCA PKCS#8: %v", err)
	}
	ecDER, err := x509.MarshalECPrivateKey(ca.Key)
	if err != nil {
		t.Fatal(err)
	}
	ecPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: ecDER})
	if _, err := LoadCA(cp, ecPEM); err != nil {
		t.Fatalf("LoadCA SEC1 EC PRIVATE KEY: %v", err)
	}

	// Fingerprint is non-empty, stable, and rejects private key PEM.
	fp1, err := Fingerprint(certPEM)
	if err != nil || fp1 == "" {
		t.Fatalf("fingerprint: %q err=%v", fp1, err)
	}
	if fp2, _ := Fingerprint(certPEM); fp2 != fp1 {
		t.Fatal("fingerprint not stable")
	}
	if _, err := Fingerprint(keyPEM); err == nil {
		t.Fatal("Fingerprint must reject private key PEM")
	}
}

func TestValidationAndHardening(t *testing.T) {
	if _, err := NewCA("", time.Hour); err == nil {
		t.Fatal("NewCA must reject empty org")
	}
	if _, err := NewCA("fleet", 0); err == nil {
		t.Fatal("NewCA must reject zero validity")
	}
	if _, err := NewCA("fleet", -time.Minute); err == nil {
		t.Fatal("NewCA must reject negative validity")
	}

	ca1, err := NewCA("fleet-1", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	ca2, err := NewCA("fleet-2", time.Hour)
	if err != nil {
		t.Fatal(err)
	}

	// LoadCA rejects mismatched cert and key.
	cp1, _, _ := ca1.PEM()
	_, kp2, _ := ca2.PEM()
	if _, err := LoadCA(cp1, kp2); err == nil {
		t.Fatal("LoadCA must reject mismatched CA cert and key")
	}

	// LoadCA rejects a leaf cert + key (non-CA).
	leafCert, leafKey, err := ca1.Issue("leaf", nil, nil, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := LoadCA(leafCert, leafKey); err == nil {
		t.Fatal("LoadCA must reject a non-CA leaf certificate")
	}

	// Issue rejects invalid validity, validity > CA expiration, nil URI, empty DNS/IP.
	if _, _, err := ca1.Issue("bad", nil, nil, 0); err == nil {
		t.Fatal("Issue must reject non-positive validity")
	}
	if _, _, err := ca1.Issue("too-long", nil, nil, 2*time.Hour); err == nil {
		t.Fatal("Issue must reject leaf validity exceeding CA expiration")
	}
	if _, _, err := ca1.IssueURI("nil-uri", nil, nil, []*url.URL{nil}, time.Minute); err == nil {
		t.Fatal("IssueURI must reject nil *url.URL")
	}
	noScheme, _ := url.Parse("fleet/agent/x")
	if _, _, err := ca1.IssueURI("no-scheme", nil, nil, []*url.URL{noScheme}, time.Minute); err == nil {
		t.Fatal("IssueURI must reject URI without scheme")
	}
	if _, _, err := ca1.Issue("empty-dns", []string{""}, nil, time.Minute); err == nil {
		t.Fatal("Issue must reject empty DNS SAN")
	}
	if _, _, err := ca1.Issue("nil-ip", nil, []net.IP{nil}, time.Minute); err == nil {
		t.Fatal("Issue must reject nil IP SAN")
	}
	if _, _, err := ca1.Issue("bad-ip-len", nil, []net.IP{{1, 2, 3}}, time.Minute); err == nil {
		t.Fatal("Issue must reject invalid-length IP SAN")
	}

	// IssueWithOptions supports client-only ExtKeyUsage scoping.
	cliCertPEM, _, err := ca1.IssueWithOptions(IssueOptions{
		CommonName:  "client-only",
		Validity:    time.Minute,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	})
	if err != nil {
		t.Fatal(err)
	}
	b, _ := pem.Decode(cliCertPEM)
	cliCert, err := x509.ParseCertificate(b.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if len(cliCert.ExtKeyUsage) != 1 || cliCert.ExtKeyUsage[0] != x509.ExtKeyUsageClientAuth {
		t.Fatalf("ExtKeyUsage = %v, want [ExtKeyUsageClientAuth]", cliCert.ExtKeyUsage)
	}

	// Nil/uninitialized CA fails safely without panicking.
	var nilCA *CA
	if _, _, err := nilCA.PEM(); err == nil {
		t.Fatal("nil CA PEM must error")
	}
	if _, _, err := nilCA.Issue("x", nil, nil, time.Minute); err == nil {
		t.Fatal("nil CA Issue must error")
	}
	if nilCA.Pool() == nil {
		t.Fatal("nil CA Pool must return non-nil empty pool")
	}
}

func TestWriteFilePermissionsAndSymlinkSafety(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "secret.key")

	// Pre-create with overly permissive 0644 mode; WriteFile must tighten to 0600.
	if err := os.WriteFile(target, []byte("old"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := WriteFile(target, []byte("new-secret")); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(target)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "new-secret" {
		t.Fatalf("WriteFile content = %q, want %q", string(got), "new-secret")
	}
	if runtime.GOOS != "windows" {
		st, err := os.Stat(target)
		if err != nil {
			t.Fatal(err)
		}
		if perm := st.Mode().Perm(); perm != 0o600 {
			t.Fatalf("WriteFile perm = %o, want 0600", perm)
		}
	}

	// WriteFile must not follow a symlink at path (replaces symlink atomically).
	outside := filepath.Join(dir, "outside.txt")
	if err := os.WriteFile(outside, []byte("untouched"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link.key")
	if err := os.Symlink(outside, link); err != nil {
		if runtime.GOOS == "windows" {
			t.Skipf("skipping symlink check on windows: %v", err)
		}
		t.Fatal(err)
	}
	if err := WriteFile(link, []byte("replaced")); err != nil {
		t.Fatal(err)
	}
	gotLink, err := os.ReadFile(link)
	if err != nil {
		t.Fatal(err)
	}
	if string(gotLink) != "replaced" {
		t.Fatalf("WriteFile link content = %q, want %q", string(gotLink), "replaced")
	}
	gotOutside, _ := os.ReadFile(outside)
	if string(gotOutside) != "untouched" {
		t.Fatalf("WriteFile followed symlink and modified target: %q", string(gotOutside))
	}
	lst, err := os.Lstat(link)
	if err != nil {
		t.Fatal(err)
	}
	if lst.Mode()&os.ModeSymlink != 0 {
		t.Fatal("expected symlink to be replaced with regular file")
	}
}

func TestRenewWithKeyAndSignCSR(t *testing.T) {
	ca, err := NewCA("renew-fleet", 2*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse("spiffe://renew-fleet/agent/athena")
	cert1PEM, keyPEM, err := ca.IssueURI("athena", nil, nil, []*url.URL{u}, 30*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	b1, _ := pem.Decode(cert1PEM)
	c1, err := x509.ParseCertificate(b1.Bytes)
	if err != nil {
		t.Fatal(err)
	}

	// RenewWithKey preserves SPKI while assigning a fresh serial number.
	cert2PEM, err := ca.RenewWithKey(keyPEM, IssueOptions{
		CommonName: "athena",
		URIs:       []*url.URL{u},
		Validity:   time.Hour,
	})
	if err != nil {
		t.Fatalf("RenewWithKey: %v", err)
	}
	b2, _ := pem.Decode(cert2PEM)
	c2, err := x509.ParseCertificate(b2.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if c1.SerialNumber.Cmp(c2.SerialNumber) == 0 {
		t.Fatal("renewed cert must have a new serial number")
	}
	if !bytes.Equal(c1.RawSubjectPublicKeyInfo, c2.RawSubjectPublicKeyInfo) {
		t.Fatal("RenewWithKey must preserve SubjectPublicKeyInfo")
	}
	if err := c2.CheckSignatureFrom(ca.Cert); err != nil {
		t.Fatalf("renewed cert signature check failed: %v", err)
	}

	// SignCSR accepts a valid ECDSA CSR and enforces CA-authoritative opts.
	csrKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject:  pkix.Name{CommonName: "untrusted-self-claim"},
		DNSNames: []string{"evil.example"},
	}, csrKey)
	if err != nil {
		t.Fatal(err)
	}
	csrPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER})
	signedPEM, err := ca.SignCSR(csrPEM, IssueOptions{
		CommonName:  "athena-csr",
		URIs:        []*url.URL{u},
		Validity:    time.Hour,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	})
	if err != nil {
		t.Fatalf("SignCSR: %v", err)
	}
	bs, _ := pem.Decode(signedPEM)
	cs, err := x509.ParseCertificate(bs.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if cs.Subject.CommonName != "athena-csr" || len(cs.DNSNames) != 0 {
		t.Fatalf("SignCSR must enforce CA opts, got CN=%q DNS=%v", cs.Subject.CommonName, cs.DNSNames)
	}
	if !csrKey.PublicKey.Equal(cs.PublicKey) {
		t.Fatal("signed CSR cert public key does not match CSR key")
	}

	// SignCSR rejects non-ECDSA (RSA) CSR and invalid PEM.
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	rsaCSRDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: "rsa-client"},
	}, rsaKey)
	if err != nil {
		t.Fatal(err)
	}
	rsaCSRPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: rsaCSRDER})
	if _, err := ca.SignCSR(rsaCSRPEM, IssueOptions{CommonName: "x", Validity: time.Hour}); err == nil {
		t.Fatal("SignCSR must reject non-ECDSA CSR")
	}
	if _, err := ca.SignCSR(cert1PEM, IssueOptions{CommonName: "x", Validity: time.Hour}); err == nil {
		t.Fatal("SignCSR must reject non-CSR PEM")
	}
}

func TestCRLIssueAndParse(t *testing.T) {
	ca, err := NewCA("crl-fleet", 2*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	otherCA, err := NewCA("other-fleet", 2*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	certPEM, _, err := ca.Issue("revoked-svc", nil, nil, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := pem.Decode(certPEM)
	c, _ := x509.ParseCertificate(b.Bytes)

	crlPEM, err := ca.IssueCRL([]RevokedCert{{SerialNumber: c.SerialNumber}}, time.Hour)
	if err != nil {
		t.Fatalf("IssueCRL: %v", err)
	}
	crl, err := ParseCRL(crlPEM, ca.Cert)
	if err != nil {
		t.Fatalf("ParseCRL: %v", err)
	}
	if len(crl.RevokedCertificateEntries) != 1 || crl.RevokedCertificateEntries[0].SerialNumber.Cmp(c.SerialNumber) != 0 {
		t.Fatalf("unexpected CRL entries: %+v", crl.RevokedCertificateEntries)
	}

	// Consecutive IssueCRL calls must produce strictly increasing CRL numbers.
	crl2PEM, err := ca.IssueCRL([]RevokedCert{{SerialNumber: c.SerialNumber}}, time.Hour)
	if err != nil {
		t.Fatalf("second IssueCRL: %v", err)
	}
	crl2, err := ParseCRL(crl2PEM, ca.Cert)
	if err != nil {
		t.Fatalf("second ParseCRL: %v", err)
	}
	if crl2.Number.Cmp(crl.Number) <= 0 {
		t.Fatalf("CRL number did not increase monotonically: %v <= %v", crl2.Number, crl.Number)
	}
	if _, err := ca.IssueCRLWithNumber(nil, big.NewInt(0), time.Hour); err == nil {
		t.Fatal("IssueCRLWithNumber must reject non-positive CRL number")
	}

	// ParseCRL must reject CRL signed by a different CA.
	if _, err := ParseCRL(crlPEM, otherCA.Cert); err == nil {
		t.Fatal("ParseCRL must reject CRL signed by untrusted CA")
	}
	// IssueCRL must reject non-positive validity or non-positive serials.
	if _, err := ca.IssueCRL(nil, 0); err == nil {
		t.Fatal("IssueCRL must reject non-positive validity")
	}
	if _, err := ca.IssueCRL([]RevokedCert{{SerialNumber: big.NewInt(0)}}, time.Hour); err == nil {
		t.Fatal("IssueCRL must reject zero serial number")
	}
}
