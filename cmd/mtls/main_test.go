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
	"strings"
	"testing"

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
		name string
		args []string
	}{
		{"no args", nil},
		{"unknown subcommand", []string{"bogus"}},
		{"init-ca trailing args", []string{"init-ca", "--dir", dir, "extra"}},
		{"init-ca zero days", []string{"init-ca", "--dir", dir, "--days", "0", "--force"}},
		{"init-ca negative days", []string{"init-ca", "--dir", dir, "--days", "-5", "--force"}},
		{"init-ca overflow days", []string{"init-ca", "--dir", dir, "--days", "999999", "--force"}},
		{"issue missing name", []string{"issue", "--dir", dir}},
		{"issue path traversal ..", []string{"issue", "--dir", dir, "--name", "../ca"}},
		{"issue path separator /", []string{"issue", "--dir", dir, "--name", "sub/svc"}},
		{"issue dot name", []string{"issue", "--dir", dir, "--name", "."}},
		{"issue invalid ip", []string{"issue", "--dir", dir, "--name", "s1", "--ip", "999.999.999.999"}},
		{"issue invalid uri (no scheme)", []string{"issue", "--dir", dir, "--name", "s2", "--uri", "fleet/agent/x"}},
		{"issue invalid usage", []string{"issue", "--dir", dir, "--name", "s3", "--usage", "admin"}},
		{"issue trailing args", []string{"issue", "--dir", dir, "--name", "s4", "--dns", "a.com", "b.com"}},
		{"issue days exceeds CA", []string{"issue", "--dir", dir, "--name", "s5", "--days", "5000"}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			code, _, _ := execCLI(tc.args...)
			if code == 0 {
				t.Fatalf("expected non-zero exit code for %v, got 0", tc.args)
			}
		})
	}
}
