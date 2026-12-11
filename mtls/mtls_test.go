package mtls

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/loudmumble/mtls-core/certgen"
)

// End-to-end proof: a server built with ServerConfig and a client built with
// ClientConfig complete a mutual TLS 1.3 handshake; a client with no cert or a
// cert from another CA is rejected.
func TestMutualTLS(t *testing.T) {
	ca, err := certgen.NewCA("test-fleet", 2*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	srvCert, srvKey, err := ca.Issue("server", []string{"localhost"}, []net.IP{net.IPv4(127, 0, 0, 1)}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	cliCert, cliKey, err := ca.Issue("client", nil, nil, time.Hour)
	if err != nil {
		t.Fatal(err)
	}

	srvCfg, err := ServerConfig(srvCert, srvKey, ca.Pool())
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		io.WriteString(w, "ok")
	}))
	ts.TLS = srvCfg
	ts.StartTLS()
	defer ts.Close()

	// 1) Valid mutual handshake → negotiates TLS 1.3.
	cliCfg, err := ClientConfig(cliCert, cliKey, ca.Pool(), "localhost")
	if err != nil {
		t.Fatal(err)
	}
	resp, err := (&http.Client{Transport: &http.Transport{TLSClientConfig: cliCfg}}).Get(ts.URL)
	if err != nil {
		t.Fatalf("valid mTLS handshake failed: %v", err)
	}
	if resp.TLS == nil || resp.TLS.Version != tls.VersionTLS13 {
		t.Fatalf("negotiated TLS version %#x, want 1.3", versionOf(resp))
	}
	resp.Body.Close()

	// 2) Client with NO certificate → rejected.
	noCert := &tls.Config{RootCAs: ca.Pool(), ServerName: "localhost", MinVersion: tls.VersionTLS13}
	if _, err := (&http.Client{Transport: &http.Transport{TLSClientConfig: noCert}}).Get(ts.URL); err == nil {
		t.Fatal("server accepted a client with no certificate")
	}

	// 3) Client cert from a DIFFERENT (untrusted) CA → rejected.
	evil, err := certgen.NewCA("evil", 2*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	eCert, eKey, err := evil.Issue("client", nil, nil, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	badCfg, err := ClientConfig(eCert, eKey, ca.Pool(), "localhost")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := (&http.Client{Transport: &http.Transport{TLSClientConfig: badCfg}}).Get(ts.URL); err == nil {
		t.Fatal("server accepted a client cert from an untrusted CA")
	}
}

func versionOf(r *http.Response) uint16 {
	if r.TLS == nil {
		return 0
	}
	return r.TLS.Version
}

// TestPeerIdentity proves channel-binding: the server derives identity from the
// peer cert it OBSERVES on the handshake — CN when there is no URI SAN, the URI
// SAN's last segment when present — plus a stable SPKI pin, and fails closed
// when there is no peer cert.
func TestPeerIdentity(t *testing.T) {
	ca, err := certgen.NewCA("test-fleet", 2*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	srvCert, srvKey, err := ca.Issue("server", []string{"localhost"}, []net.IP{net.IPv4(127, 0, 0, 1)}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	srvCfg, err := ServerConfig(srvCert, srvKey, ca.Pool())
	if err != nil {
		t.Fatal(err)
	}
	// The server echoes the identity it observes from the peer certificate.
	ts := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id, err := PeerIdentity(r.TLS)
		if err != nil {
			http.Error(w, err.Error(), http.StatusUnauthorized)
			return
		}
		io.WriteString(w, id.Name+"|"+id.URI+"|"+id.SPKIFingerprint)
	}))
	ts.TLS = srvCfg
	ts.StartTLS()
	defer ts.Close()

	call := func(cert, key []byte) []string {
		t.Helper()
		cfg, err := ClientConfig(cert, key, ca.Pool(), "localhost")
		if err != nil {
			t.Fatal(err)
		}
		resp, err := (&http.Client{Transport: &http.Transport{TLSClientConfig: cfg}}).Get(ts.URL)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return strings.SplitN(string(b), "|", 3)
	}

	// 1) CN fallback — cert with CN=athena, no URI SAN (today's fleet certs).
	cnCert, cnKey, err := ca.Issue("athena", nil, nil, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	got := call(cnCert, cnKey)
	if got[0] != "athena" {
		t.Fatalf("CN-fallback name = %q, want athena", got[0])
	}
	if got[1] != "" {
		t.Fatalf("expected empty URI for a CN-only cert, got %q", got[1])
	}
	if len(got[2]) != 64 {
		t.Fatalf("SPKI fingerprint = %q (len %d), want 64 hex chars", got[2], len(got[2]))
	}

	// 2) URI SAN — spiffe://fleet/agent/athena resolves Name to the last segment.
	u, _ := url.Parse("spiffe://fleet/agent/athena")
	uriCert, uriKey, err := ca.IssueURI("athena-leaf", nil, nil, []*url.URL{u}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	got = call(uriCert, uriKey)
	if got[0] != "athena" {
		t.Fatalf("URI-derived name = %q, want athena", got[0])
	}
	if got[1] != "spiffe://fleet/agent/athena" {
		t.Fatalf("URI = %q, want spiffe://fleet/agent/athena", got[1])
	}

	// 3) Multi-URI SAN — preserves all URI SANs in URIs.
	u1, _ := url.Parse("spiffe://fleet/agent/athena")
	u2, _ := url.Parse("spiffe://fleet/role/admin")
	multiCert, multiKey, err := ca.IssueURI("athena-multi", nil, nil, []*url.URL{u1, u2}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	multiCfg, err := ClientConfig(multiCert, multiKey, ca.Pool(), "localhost")
	if err != nil {
		t.Fatal(err)
	}
	resp, err := (&http.Client{Transport: &http.Transport{TLSClientConfig: multiCfg}}).Get(ts.URL)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	// Also verify PeerIdentity directly on a verified client-side ConnectionState
	// and via a handler inspecting full Identity.
	var observed Identity
	ts2 := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var perr error
		observed, perr = PeerIdentity(r.TLS)
		if perr != nil {
			http.Error(w, perr.Error(), http.StatusUnauthorized)
			return
		}
		io.WriteString(w, "ok")
	}))
	ts2.TLS = srvCfg
	ts2.StartTLS()
	defer ts2.Close()
	resp2, err := (&http.Client{Transport: &http.Transport{TLSClientConfig: multiCfg}}).Get(ts2.URL)
	if err != nil {
		t.Fatal(err)
	}
	resp2.Body.Close()
	if len(observed.URIs) != 2 || observed.URIs[0] != u1.String() || observed.URIs[1] != u2.String() {
		t.Fatalf("observed.URIs = %v, want [%s %s]", observed.URIs, u1, u2)
	}

	// 4) Fail closed — no peer certificate / no connection state.
	if _, err := PeerIdentity(nil); err == nil {
		t.Fatal("PeerIdentity(nil) must error (fail closed)")
	}

	// 5) Fail closed — unverified PeerCertificates (e.g. RequireAnyClientCert).
	evilCA, err := certgen.NewCA("evil", 2*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	forgedCert, forgedKey, err := evilCA.IssueURI("forged", nil, nil, []*url.URL{u1}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	unverifiedSrvCfg := srvCfg.Clone()
	unverifiedSrvCfg.ClientAuth = tls.RequireAnyClientCert
	unverifiedSrvCfg.ClientCAs = nil
	var unverifiedErr error
	tsUnverified := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, unverifiedErr = PeerIdentity(r.TLS)
		if unverifiedErr != nil {
			http.Error(w, unverifiedErr.Error(), http.StatusUnauthorized)
			return
		}
		io.WriteString(w, "should-not-succeed")
	}))
	tsUnverified.TLS = unverifiedSrvCfg
	tsUnverified.StartTLS()
	defer tsUnverified.Close()

	forgedCliCfg, err := ClientConfig(forgedCert, forgedKey, ca.Pool(), "localhost")
	if err != nil {
		t.Fatal(err)
	}
	uResp, err := (&http.Client{Transport: &http.Transport{TLSClientConfig: forgedCliCfg}}).Get(tsUnverified.URL)
	if err != nil {
		t.Fatalf("unexpected transport error on RequireAnyClientCert test: %v", err)
	}
	uResp.Body.Close()
	if unverifiedErr == nil || uResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("PeerIdentity accepted unverified peer certificate: status=%d err=%v", uResp.StatusCode, unverifiedErr)
	}

	// 6) Fail closed — verified cert with neither URI SAN nor CommonName.
	emptyCert, emptyKey, err := ca.Issue("", nil, nil, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	emptyCliCfg, err := ClientConfig(emptyCert, emptyKey, ca.Pool(), "localhost")
	if err != nil {
		t.Fatal(err)
	}
	eResp, err := (&http.Client{Transport: &http.Transport{TLSClientConfig: emptyCliCfg}}).Get(ts.URL)
	if err != nil {
		t.Fatal(err)
	}
	eResp.Body.Close()
	if eResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("PeerIdentity accepted cert with empty CN and no URI SAN: status=%d", eResp.StatusCode)
	}
}

// TestPostQuantumKeyExchange proves that ClientConfig and ServerConfig
// negotiate the X25519MLKEM768 hybrid PQ key exchange on Go 1.24+.
func TestPostQuantumKeyExchange(t *testing.T) {
	ca, err := certgen.NewCA("pq-fleet", 2*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	srvCert, srvKey, err := ca.Issue("server", []string{"localhost"}, []net.IP{net.IPv4(127, 0, 0, 1)}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	cliCert, cliKey, err := ca.Issue("client", nil, nil, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	srvCfg, err := ServerConfig(srvCert, srvKey, ca.Pool())
	if err != nil {
		t.Fatal(err)
	}
	// Restrict server exclusively to X25519MLKEM768; ClientConfig uses defaults.
	srvCfg.CurvePreferences = []tls.CurveID{tls.X25519MLKEM768}

	ts := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		io.WriteString(w, "pq-ok")
	}))
	ts.TLS = srvCfg
	ts.StartTLS()
	defer ts.Close()

	cliCfg, err := ClientConfig(cliCert, cliKey, ca.Pool(), "localhost")
	if err != nil {
		t.Fatal(err)
	}
	resp, err := (&http.Client{Transport: &http.Transport{TLSClientConfig: cliCfg}}).Get(ts.URL)
	if err != nil {
		t.Fatalf("X25519MLKEM768 mTLS handshake failed: %v", err)
	}
	resp.Body.Close()
}

func TestLoadCertPool(t *testing.T) {
	ca, err := certgen.NewCA("pool-test", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	caPEM, _, err := ca.PEM()
	if err != nil {
		t.Fatal(err)
	}
	if pool, err := LoadCertPool(caPEM); err != nil || pool == nil {
		t.Fatalf("LoadCertPool valid PEM failed: pool=%v err=%v", pool, err)
	}
	if _, err := LoadCertPool([]byte("not-a-pem")); err == nil {
		t.Fatal("LoadCertPool must error on invalid PEM")
	}
	if _, err := LoadCertPool(nil); err == nil {
		t.Fatal("LoadCertPool must error on empty PEM")
	}
}

// TestEndToEndLifecycle proves all features work together simultaneously:
// TLS 1.3 + X25519MLKEM768, DynamicServerConfig/DynamicClientConfig with
// CertReloader, chained WithRevocation + WithPeerAuthorizer, key-preserving
// RenewWithKey (identical SPKIFingerprint), CRL revocation, CSR signing, and
// SPKI-pin revocation.
func TestEndToEndLifecycle(t *testing.T) {
	dir := t.TempDir()
	ca, err := certgen.NewCA("lifecycle", 2*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	caPEM, _, err := ca.PEM()
	if err != nil {
		t.Fatal(err)
	}
	pool, err := LoadCertPool(caPEM)
	if err != nil {
		t.Fatal(err)
	}

	// Write server and initial client certs to disk.
	srvCert, srvKey, err := ca.Issue("server", []string{"localhost"}, []net.IP{net.IPv4(127, 0, 0, 1)}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	srvCertPath := filepath.Join(dir, "srv.crt")
	srvKeyPath := filepath.Join(dir, "srv.key")
	if err := certgen.WriteFile(srvCertPath, srvCert); err != nil {
		t.Fatal(err)
	}
	if err := certgen.WriteFile(srvKeyPath, srvKey); err != nil {
		t.Fatal(err)
	}

	athenaURI, _ := url.Parse("spiffe://lifecycle/agent/athena")
	cliCert1, cliKey1, err := ca.IssueURI("athena", nil, nil, []*url.URL{athenaURI}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	cliCertPath := filepath.Join(dir, "cli.crt")
	cliKeyPath := filepath.Join(dir, "cli.key")
	if err := certgen.WriteFile(cliCertPath, cliCert1); err != nil {
		t.Fatal(err)
	}
	if err := certgen.WriteFile(cliKeyPath, cliKey1); err != nil {
		t.Fatal(err)
	}

	srvReloader, err := NewCertReloader(srvCertPath, srvKeyPath)
	if err != nil {
		t.Fatal(err)
	}
	cliReloader, err := NewCertReloader(cliCertPath, cliKeyPath)
	if err != nil {
		t.Fatal(err)
	}

	rl := NewRevocationList()
	srvCfg, err := DynamicServerConfig(
		srvReloader, pool,
		WithRevocation(rl),
		WithPeerAuthorizer(func(id Identity) error {
			if id.URI != athenaURI.String() {
				return errors.New("unauthorized URI")
			}
			return nil
		}),
	)
	if err != nil {
		t.Fatal(err)
	}
	// Require PQ hybrid key exchange simultaneously with all other features.
	srvCfg.CurvePreferences = []tls.CurveID{tls.X25519MLKEM768}

	ts := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id, err := PeerIdentity(r.TLS)
		if err != nil {
			http.Error(w, err.Error(), http.StatusUnauthorized)
			return
		}
		serial := r.TLS.VerifiedChains[0][0].SerialNumber.Text(16)
		io.WriteString(w, id.URI+"|"+id.SPKIFingerprint+"|"+serial)
	}))
	ts.TLS = srvCfg
	ts.StartTLS()
	defer ts.Close()

	cliCfg, err := DynamicClientConfig(cliReloader, pool, "localhost", WithRevocation(rl))
	if err != nil {
		t.Fatal(err)
	}
	doCall := func(cfg *tls.Config) ([]string, error) {
		client := &http.Client{Transport: &http.Transport{TLSClientConfig: cfg, DisableKeepAlives: true}}
		resp, err := client.Get(ts.URL)
		if err != nil {
			return nil, err
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return strings.SplitN(string(b), "|", 3), nil
	}

	// 1) Initial authorized handshake succeeds.
	got1, err := doCall(cliCfg)
	if err != nil {
		t.Fatalf("initial handshake failed: %v", err)
	}
	if got1[0] != athenaURI.String() {
		t.Fatalf("URI = %q, want %q", got1[0], athenaURI.String())
	}
	initialSPKI, initialSerial := got1[1], got1[2]

	// 2) Valid CA-signed client with unauthorized URI is rejected at handshake.
	lokiURI, _ := url.Parse("spiffe://lifecycle/agent/loki")
	lokiCert, lokiKey, err := ca.IssueURI("loki", nil, nil, []*url.URL{lokiURI}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	lokiCfg, err := ClientConfig(lokiCert, lokiKey, pool, "localhost")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := doCall(lokiCfg); err == nil {
		t.Fatal("WithPeerAuthorizer must reject unauthorized URI at handshake")
	}

	// 3) Key-preserving renewal + hot-reload: same SPKIFingerprint, new serial.
	renewedPEM, err := ca.RenewWithKey(cliKey1, certgen.IssueOptions{
		CommonName: "athena",
		URIs:       []*url.URL{athenaURI},
		Validity:   time.Hour,
	})
	if err != nil {
		t.Fatalf("RenewWithKey: %v", err)
	}
	if err := certgen.WriteFile(cliCertPath, renewedPEM); err != nil {
		t.Fatal(err)
	}
	if err := cliReloader.Reload(); err != nil {
		t.Fatalf("cliReloader.Reload: %v", err)
	}
	got2, err := doCall(cliCfg)
	if err != nil {
		t.Fatalf("post-renewal handshake failed: %v", err)
	}
	if got2[1] != initialSPKI {
		t.Fatalf("SPKIFingerprint changed across RenewWithKey: got %q want %q", got2[1], initialSPKI)
	}
	if got2[2] == initialSerial {
		t.Fatal("serial number did not change after hot-reload")
	}

	// 4) Failed Reload leaves the exact previous active certificate intact.
	badCertPath := filepath.Join(dir, "bad.crt")
	badKeyPath := filepath.Join(dir, "bad.key")
	if err := certgen.WriteFile(badCertPath, srvCert); err != nil {
		t.Fatal(err)
	}
	if err := certgen.WriteFile(badKeyPath, srvKey); err != nil {
		t.Fatal(err)
	}
	resilient, err := NewCertReloader(badCertPath, badKeyPath)
	if err != nil {
		t.Fatal(err)
	}
	origActive, err := resilient.GetCertificate(nil)
	if err != nil || origActive == nil || len(origActive.Certificate) == 0 {
		t.Fatalf("initial GetCertificate failed: cert=%v err=%v", origActive, err)
	}
	origLeafDER := append([]byte(nil), origActive.Certificate[0]...)
	if err := os.WriteFile(badCertPath, []byte("corrupt"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := resilient.Reload(); err == nil {
		t.Fatal("Reload on corrupt cert must error")
	}
	afterActive, err := resilient.GetCertificate(nil)
	if err != nil || afterActive == nil || len(afterActive.Certificate) == 0 {
		t.Fatalf("active cert lost after failed Reload: cert=%v err=%v", afterActive, err)
	}
	if !bytes.Equal(afterActive.Certificate[0], origLeafDER) {
		t.Fatal("failed Reload did not retain the previous active leaf certificate")
	}

	// 5) CRL revocation blocks the renewed cert immediately.
	rb, _ := pem.Decode(renewedPEM)
	renewedCert, _ := x509.ParseCertificate(rb.Bytes)
	crlPEM, err := ca.IssueCRL([]certgen.RevokedCert{{SerialNumber: renewedCert.SerialNumber}}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	crl, err := certgen.ParseCRL(crlPEM, ca.Cert)
	if err != nil {
		t.Fatal(err)
	}
	if err := rl.AddCRL(crl); err != nil {
		t.Fatal(err)
	}
	if _, err := doCall(cliCfg); err == nil {
		t.Fatal("revoked certificate was accepted after CRL update")
	}

	// 6) Replacement via SignCSR + hot-reload restores access with a new SPKI.
	newKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: "athena"},
	}, newKey)
	if err != nil {
		t.Fatal(err)
	}
	csrPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER})
	csrCertPEM, err := ca.SignCSR(csrPEM, certgen.IssueOptions{
		CommonName: "athena",
		URIs:       []*url.URL{athenaURI},
		Validity:   time.Hour,
	})
	if err != nil {
		t.Fatalf("SignCSR: %v", err)
	}
	newKeyDER, _ := x509.MarshalPKCS8PrivateKey(newKey)
	newKeyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: newKeyDER})
	if err := certgen.WriteFile(cliCertPath, csrCertPEM); err != nil {
		t.Fatal(err)
	}
	if err := certgen.WriteFile(cliKeyPath, newKeyPEM); err != nil {
		t.Fatal(err)
	}
	if err := cliReloader.Reload(); err != nil {
		t.Fatalf("Reload after SignCSR: %v", err)
	}
	got3, err := doCall(cliCfg)
	if err != nil {
		t.Fatalf("handshake after SignCSR replacement failed: %v", err)
	}
	if got3[1] == initialSPKI {
		t.Fatal("expected new SPKIFingerprint after key rotation via SignCSR")
	}

	// 7) SPKI-pin revocation immediately blocks the replacement cert.
	rl.RevokeSPKI(got3[1])
	if _, err := doCall(cliCfg); err == nil {
		t.Fatal("certificate was accepted after SPKI revocation")
	}
}

func TestRevocationIssuerScopeAndStaleCRL(t *testing.T) {
	ca1, err := certgen.NewCA("issuer-one", 2*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	ca2, err := certgen.NewCA("issuer-two", 2*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	c1PEM, _, err := ca1.Issue("peer-1", nil, nil, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	c2PEM, _, err := ca2.Issue("peer-2", nil, nil, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	b1, _ := pem.Decode(c1PEM)
	leaf1, _ := x509.ParseCertificate(b1.Bytes)
	b2, _ := pem.Decode(c2PEM)
	leaf2, _ := x509.ParseCertificate(b2.Bytes)

	// Revoke leaf2's serial number under ca1's CRL — must NOT revoke leaf2 (issued by ca2).
	crl1PEM, err := ca1.IssueCRL([]certgen.RevokedCert{{SerialNumber: leaf2.SerialNumber}}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	crl1, err := certgen.ParseCRL(crl1PEM, ca1.Cert)
	if err != nil {
		t.Fatal(err)
	}
	rl := NewRevocationList()
	if err := rl.AddCRL(crl1); err != nil {
		t.Fatal(err)
	}
	if rl.IsRevoked(leaf2) {
		t.Fatal("CRL from ca1 must not revoke certificate issued by ca2")
	}
	if rl.IsRevoked(leaf1) {
		t.Fatal("unrevoked certificate from ca1 reported as revoked")
	}

	// Re-importing the same or older CRL number from ca1 must be rejected as stale.
	if err := rl.AddCRL(crl1); err == nil {
		t.Fatal("AddCRL must reject stale/duplicate CRL number from same issuer")
	}

	// Distinct CA keys with the exact same subject name must keep separate
	// CRL buckets and number watermarks (e.g. during name-preserving CA rotation).
	rotA, err := certgen.NewCA("shared-name", 2*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	rotB, err := certgen.NewCA("shared-name", 2*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	rotLeafBPEM, _, err := rotB.Issue("leaf-b", nil, nil, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	rbB, _ := pem.Decode(rotLeafBPEM)
	rotLeafB, _ := x509.ParseCertificate(rbB.Bytes)
	crlAPEM, err := rotA.IssueCRLWithNumber([]certgen.RevokedCert{{SerialNumber: rotLeafB.SerialNumber}}, big.NewInt(5), time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	crlA, err := certgen.ParseCRL(crlAPEM, rotA.Cert)
	if err != nil {
		t.Fatal(err)
	}
	crlBPEM, err := rotB.IssueCRLWithNumber(nil, big.NewInt(1), time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	crlB, err := certgen.ParseCRL(crlBPEM, rotB.Cert)
	if err != nil {
		t.Fatal(err)
	}
	if err := rl.AddCRL(crlA); err != nil {
		t.Fatalf("AddCRL(rotA #5): %v", err)
	}
	if err := rl.AddCRL(crlB); err != nil {
		t.Fatalf("AddCRL(rotB #1) must not be rejected by rotA's watermark: %v", err)
	}
	if rl.IsRevoked(rotLeafB) {
		t.Fatal("CRL from rotA must not revoke leaf issued by rotB with same subject name")
	}

	// GetClientCertificate returns empty cert when CRI doesn't accept active cert.
	dir := t.TempDir()
	cPath := filepath.Join(dir, "c.crt")
	kPath := filepath.Join(dir, "c.key")
	cPEM, kPEM, err := ca1.Issue("cli", nil, nil, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	_ = certgen.WriteFile(cPath, cPEM)
	_ = certgen.WriteFile(kPath, kPEM)
	reloader, err := NewCertReloader(cPath, kPath)
	if err != nil {
		t.Fatal(err)
	}
	cri := &tls.CertificateRequestInfo{
		AcceptableCAs: [][]byte{ca2.Cert.RawSubject},
		SignatureSchemes: []tls.SignatureScheme{
			tls.ECDSAWithP256AndSHA256,
		},
		Version: tls.VersionTLS13,
	}
	got, err := reloader.GetClientCertificate(cri)
	if err != nil {
		t.Fatalf("GetClientCertificate unexpected error: %v", err)
	}
	if len(got.Certificate) != 0 {
		t.Fatal("expected empty certificate when CRI does not accept active cert")
	}
}
