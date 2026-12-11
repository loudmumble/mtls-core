package main

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/loudmumble/mtls-core/certgen"
	"github.com/loudmumble/mtls-core/mtls"
)

func execCLI(args ...string) (code int, stdout, stderr string) {
	var outBuf, errBuf bytes.Buffer
	code = run(args, &outBuf, &errBuf)
	return code, outBuf.String(), errBuf.String()
}

func TestCLIInitCAAndIssueEndToEnd(t *testing.T) {
	dir := t.TempDir()

	// 1. init-ca creates ca.crt and ca.key with 0600 permissions.
	code, out, errOut := execCLI("init-ca", "--org", "test-fleet", "--dir", dir)
	if code != 0 {
		t.Fatalf("init-ca failed (code=%d): %s", code, errOut)
	}
	if !strings.Contains(out, "CA created:") {
		t.Fatalf("unexpected stdout: %q", out)
	}

	// 2. Re-running init-ca without --force must refuse to overwrite.
	code, _, errOut = execCLI("init-ca", "--org", "test-fleet", "--dir", dir)
	if code == 0 || !strings.Contains(errOut, "--force") {
		t.Fatalf("expected overwrite refusal, got code=%d stderr=%q", code, errOut)
	}

	// 3. Re-running init-ca with --force succeeds.
	code, _, errOut = execCLI("init-ca", "--org", "test-fleet", "--dir", dir, "--force")
	if code != 0 {
		t.Fatalf("init-ca --force failed (code=%d): %s", code, errOut)
	}

	// 4. Issue a server cert with explicit --dns and --ip.
	srvDir := filepath.Join(dir, "srv")
	code, _, errOut = execCLI("issue",
		"--dir", dir,
		"--name", "api",
		"--dns", "localhost,api.internal",
		"--ip", "127.0.0.1",
		"--usage", "server",
		"--out", srvDir,
	)
	if code != 0 {
		t.Fatalf("issue server failed (code=%d): %s", code, errOut)
	}

	// 5. Issue a client-only cert with --uri and NO --dns: must NOT embed DNS:localhost.
	cliDir := filepath.Join(dir, "cli")
	code, _, errOut = execCLI("issue",
		"--dir", dir,
		"--name", "agent-1",
		"--uri", "spiffe://test-fleet/agent/agent-1",
		"--usage", "client",
		"--out", cliDir,
	)
	if code != 0 {
		t.Fatalf("issue client failed (code=%d): %s", code, errOut)
	}

	cliCertPEM, err := os.ReadFile(filepath.Join(cliDir, "agent-1.crt"))
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(cliCertPEM)
	cliCert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if len(cliCert.DNSNames) != 0 {
		t.Fatalf("client-only cert unexpectedly received DNS SANs: %v", cliCert.DNSNames)
	}
	if len(cliCert.ExtKeyUsage) != 1 || cliCert.ExtKeyUsage[0] != x509.ExtKeyUsageClientAuth {
		t.Fatalf("client-only ExtKeyUsage = %v, want [ExtKeyUsageClientAuth]", cliCert.ExtKeyUsage)
	}

	// 6. Re-issuing without --force must refuse to overwrite.
	code, _, errOut = execCLI("issue", "--dir", dir, "--name", "agent-1", "--out", cliDir)
	if code == 0 || !strings.Contains(errOut, "--force") {
		t.Fatalf("expected issue overwrite refusal, got code=%d stderr=%q", code, errOut)
	}

	// 7. End-to-end mTLS handshake with the CLI-issued certs.
	caPEM, err := os.ReadFile(filepath.Join(dir, "ca.crt"))
	if err != nil {
		t.Fatal(err)
	}
	pool, err := mtls.LoadCertPool(caPEM)
	if err != nil {
		t.Fatal(err)
	}
	srvCertPEM, _ := os.ReadFile(filepath.Join(srvDir, "api.crt"))
	srvKeyPEM, _ := os.ReadFile(filepath.Join(srvDir, "api.key"))
	cliKeyPEM, _ := os.ReadFile(filepath.Join(cliDir, "agent-1.key"))

	srvCfg, err := mtls.ServerConfig(srvCertPEM, srvKeyPEM, pool)
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id, err := mtls.PeerIdentity(r.TLS)
		if err != nil {
			http.Error(w, err.Error(), http.StatusUnauthorized)
			return
		}
		io.WriteString(w, id.URI)
	}))
	ts.TLS = srvCfg
	ts.StartTLS()
	defer ts.Close()

	cliCfg, err := mtls.ClientConfig(cliCertPEM, cliKeyPEM, pool, "localhost")
	if err != nil {
		t.Fatal(err)
	}
	resp, err := (&http.Client{Transport: &http.Transport{TLSClientConfig: cliCfg}}).Get(ts.URL)
	if err != nil {
		t.Fatalf("mTLS handshake with CLI certs failed: %v", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if string(body) != "spiffe://test-fleet/agent/agent-1" {
		t.Fatalf("PeerIdentity URI = %q, want spiffe://test-fleet/agent/agent-1", string(body))
	}
}

func TestCLIValidationFailures(t *testing.T) {
	dir := t.TempDir()
	if code, _, errOut := execCLI("init-ca", "--org", "fleet", "--dir", dir); code != 0 {
		t.Fatalf("setup init-ca failed: %s", errOut)
	}

	cases := []struct {
		name     string
		args     []string
		wantCode int
	}{
		{"no args", nil, 2},
		{"unknown subcommand", []string{"bogus"}, 2},
		{"init-ca trailing args", []string{"init-ca", "--dir", dir, "extra"}, 2},
		{"init-ca zero days", []string{"init-ca", "--dir", dir, "--days", "0", "--force"}, 2},
		{"init-ca negative days", []string{"init-ca", "--dir", dir, "--days", "-5", "--force"}, 2},
		{"init-ca overflow days", []string{"init-ca", "--dir", dir, "--days", "999999", "--force"}, 2},
		{"issue missing name", []string{"issue", "--dir", dir}, 2},
		{"issue path traversal ..", []string{"issue", "--dir", dir, "--name", "../ca"}, 2},
		{"issue path separator /", []string{"issue", "--dir", dir, "--name", "sub/svc"}, 2},
		{"issue dot name", []string{"issue", "--dir", dir, "--name", "."}, 2},
		{"issue invalid ip", []string{"issue", "--dir", dir, "--name", "s1", "--ip", "999.999.999.999"}, 2},
		{"issue invalid uri (no scheme)", []string{"issue", "--dir", dir, "--name", "s2", "--uri", "fleet/agent/x"}, 2},
		{"issue invalid usage", []string{"issue", "--dir", dir, "--name", "s3", "--usage", "admin"}, 2},
		{"issue trailing args", []string{"issue", "--dir", dir, "--name", "s4", "--dns", "a.com", "b.com"}, 2},
		{"issue days exceeds CA", []string{"issue", "--dir", dir, "--name", "s5", "--days", "5000"}, 1},
		{"renew missing key flag", []string{"renew", "--dir", dir, "--name", "s6"}, 2},
		{"renew missing key file", []string{"renew", "--dir", dir, "--name", "s6", "--key", filepath.Join(dir, "nope.key")}, 1},
		{"renew trailing args", []string{"renew", "--dir", dir, "--name", "s6", "--key", "k.key", "extra"}, 2},
		{"revoke missing cert", []string{"revoke", "--dir", dir}, 2},
		{"revoke zero days", []string{"revoke", "--dir", dir, "--cert", "c.crt", "--days", "0"}, 2},
		{"revoke trailing args", []string{"revoke", "--dir", dir, "--cert", "c.crt", "extra"}, 2},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			code, _, _ := execCLI(tc.args...)
			if code != tc.wantCode {
				t.Fatalf("exit code for %v = %d, want %d", tc.args, code, tc.wantCode)
			}
		})
	}
}

func TestCLIRenewAndRevoke(t *testing.T) {
	dir := t.TempDir()
	if code, _, errOut := execCLI("init-ca", "--org", "fleet", "--dir", dir); code != 0 {
		t.Fatalf("init-ca failed: %s", errOut)
	}
	svcDir := filepath.Join(dir, "agent")
	if code, _, errOut := execCLI("issue",
		"--dir", dir, "--name", "agent-1",
		"--uri", "spiffe://fleet/agent/agent-1",
		"--usage", "client", "--out", svcDir,
	); code != 0 {
		t.Fatalf("issue failed: %s", errOut)
	}

	certPath := filepath.Join(svcDir, "agent-1.crt")
	keyPath := filepath.Join(svcDir, "agent-1.key")
	origPEM, _ := os.ReadFile(certPath)
	ob, _ := pem.Decode(origPEM)
	origCert, _ := x509.ParseCertificate(ob.Bytes)

	// Renew without --force refuses to overwrite existing cert.
	if code, _, errOut := execCLI("renew",
		"--dir", dir, "--name", "agent-1", "--key", keyPath,
		"--uri", "spiffe://fleet/agent/agent-1", "--usage", "client", "--out", svcDir,
	); code == 0 || !strings.Contains(errOut, "--force") {
		t.Fatalf("expected overwrite refusal on renew, got code=%d err=%q", code, errOut)
	}

	// Renew with --force preserves SPKI and rotates serial number.
	if code, _, errOut := execCLI("renew",
		"--dir", dir, "--name", "agent-1", "--key", keyPath,
		"--uri", "spiffe://fleet/agent/agent-1", "--usage", "client", "--out", svcDir, "--force",
	); code != 0 {
		t.Fatalf("renew --force failed: %s", errOut)
	}
	newPEM, _ := os.ReadFile(certPath)
	nb, _ := pem.Decode(newPEM)
	newCert, _ := x509.ParseCertificate(nb.Bytes)
	if !bytes.Equal(origCert.RawSubjectPublicKeyInfo, newCert.RawSubjectPublicKeyInfo) {
		t.Fatal("CLI renew did not preserve SPKI")
	}
	if origCert.SerialNumber.Cmp(newCert.SerialNumber) == 0 {
		t.Fatal("CLI renew did not assign a new serial number")
	}

	// Revoke the renewed cert and verify CRL parses cleanly with CRL number 1.
	if code, _, errOut := execCLI("revoke", "--dir", dir, "--cert", certPath); code != 0 {
		t.Fatalf("revoke failed: %s", errOut)
	}
	crlPath := filepath.Join(dir, "ca.crl")
	crlPEM, err := os.ReadFile(crlPath)
	if err != nil {
		t.Fatal(err)
	}
	caPEM, _ := os.ReadFile(filepath.Join(dir, "ca.crt"))
	cab, _ := pem.Decode(caPEM)
	caCert, _ := x509.ParseCertificate(cab.Bytes)
	crl1, err := certgen.ParseCRL(crlPEM, caCert)
	if err != nil {
		t.Fatalf("ParseCRL on CLI output: %v", err)
	}
	if crl1.Number == nil || crl1.Number.Int64() != 1 {
		t.Fatalf("first CRL number = %v, want 1", crl1.Number)
	}
	rl := mtls.NewRevocationList()
	if err := rl.AddCRL(crl1); err != nil {
		t.Fatal(err)
	}
	if !rl.IsRevoked(newCert) {
		t.Fatal("revoked cert not marked revoked in RevocationList")
	}

	// Revoking a second cert increments CRL number monotonically to 2.
	if code, _, errOut := execCLI("issue", "--dir", dir, "--name", "agent-2", "--out", svcDir); code != 0 {
		t.Fatalf("issue agent-2 failed: %s", errOut)
	}
	if code, _, errOut := execCLI("revoke", "--dir", dir, "--cert", filepath.Join(svcDir, "agent-2.crt")); code != 0 {
		t.Fatalf("second revoke failed: %s", errOut)
	}
	crl2PEM, err := os.ReadFile(crlPath)
	if err != nil {
		t.Fatal(err)
	}
	crl2, err := certgen.ParseCRL(crl2PEM, caCert)
	if err != nil {
		t.Fatal(err)
	}
	if crl2.Number == nil || crl2.Number.Int64() != 2 {
		t.Fatalf("second CRL number = %v, want 2", crl2.Number)
	}
	if len(crl2.RevokedCertificateEntries) != 2 {
		t.Fatalf("expected 2 revoked entries in CRL #2, got %d", len(crl2.RevokedCertificateEntries))
	}
	if err := rl.AddCRL(crl2); err != nil {
		t.Fatalf("AddCRL(crl2) failed: %v", err)
	}

	// Verify all generated files (.crt, .key, .crl) are 0600 on POSIX platforms.
	if runtime.GOOS != "windows" {
		for _, p := range []string{filepath.Join(dir, "ca.crt"), filepath.Join(dir, "ca.key"), certPath, keyPath, crlPath} {
			st, err := os.Stat(p)
			if err != nil {
				t.Fatal(err)
			}
			if perm := st.Mode().Perm(); perm != 0o600 {
				t.Fatalf("%s perm = %o, want 0600", p, perm)
			}
		}
	}

	// Revoking a cert from a different CA must fail.
	otherDir := t.TempDir()
	if code, _, errOut := execCLI("init-ca", "--org", "other", "--dir", otherDir); code != 0 {
		t.Fatalf("other init-ca failed: %s", errOut)
	}
	if code, _, errOut := execCLI("issue", "--dir", otherDir, "--name", "other-svc"); code != 0 {
		t.Fatalf("other issue failed: %s", errOut)
	}
	if code, _, _ := execCLI("revoke", "--dir", dir, "--cert", filepath.Join(otherDir, "other-svc.crt")); code == 0 {
		t.Fatal("revoke must reject certificate issued by a different CA")
	}
}
