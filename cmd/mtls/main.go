// Command mtls bootstraps a fleet CA, issues and renews per-service
// certificates, and manages X.509 CRLs for mTLS-core. All output is plain PEM,
// usable from any language (Go imports the packages directly; Python/Node load
// the .crt/.key files). On POSIX platforms, files are replaced atomically with
// 0600 permissions; Windows deployments must restrict file access via
// filesystem ACLs.
//
//	mtls init-ca --org NAME --dir DIR [--days 3650] [--force]
//	mtls issue   --dir DIR --name NAME [--dns a,b] [--ip <ip-list>] [--uri spiffe://fleet/agent/NAME] [--usage both|server|client] [--out DIR] [--days 825] [--force]
//	mtls renew   --dir DIR --name NAME --key KEY_PATH [--dns a,b] [--ip <ip-list>] [--uri spiffe://fleet/agent/NAME] [--usage both|server|client] [--out DIR] [--days 825] [--force]
//	mtls revoke  --dir DIR --cert CERT_PATH [--crl OUT_PATH] [--days 7]
package main

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/loudmumble/mtls-core/certgen"
)

// maxValidityDays is the largest whole number of days representable in a
// Go time.Duration (int64 nanoseconds) without integer overflow.
const maxValidityDays = 106751

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) < 1 {
		usage(stderr)
		return 2
	}
	switch args[0] {
	case "init-ca":
		return initCA(args[1:], stdout, stderr)
	case "issue":
		return issue(args[1:], stdout, stderr)
	case "renew":
		return renew(args[1:], stdout, stderr)
	case "revoke":
		return revoke(args[1:], stdout, stderr)
	default:
		usage(stderr)
		return 2
	}
}

func usage(w io.Writer) {
	fmt.Fprintln(w, `mtls — mTLS-core CA + certificate tool

  mtls init-ca --org NAME --dir DIR [--days 3650] [--force]
        Create a fleet CA (ca.crt, ca.key) in DIR.

  mtls issue --dir DIR --name NAME [--dns a,b] [--ip <ip-list>] [--uri spiffe://fleet/agent/NAME] [--usage both|server|client] [--out DIR] [--days 825] [--force]
        Issue NAME.crt / NAME.key signed by the CA in DIR.

  mtls renew --dir DIR --name NAME --key KEY_PATH [--dns a,b] [--ip <ip-list>] [--uri spiffe://fleet/agent/NAME] [--usage both|server|client] [--out DIR] [--days 825] [--force]
        Renew NAME.crt using an existing private key (preserves SPKI fingerprint).

  mtls revoke --dir DIR --cert CERT_PATH [--crl OUT_PATH] [--days 7]
        Revoke CERT_PATH and write an updated signed CRL (default: DIR/ca.crl).`)
}

func initCA(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("init-ca", flag.ContinueOnError)
	fs.SetOutput(stderr)
	org := fs.String("org", "fleet", "organization / CA name")
	dir := fs.String("dir", ".", "output directory for ca.crt/ca.key")
	days := fs.Int("days", 3650, "validity in days")
	force := fs.Bool("force", false, "overwrite existing ca.crt/ca.key")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "init-ca: unexpected arguments: %s\n", strings.Join(fs.Args(), " "))
		return 2
	}
	validity, err := validateDays(*days)
	if err != nil {
		fmt.Fprintln(stderr, "init-ca:", err)
		return 2
	}

	crtPath := filepath.Join(*dir, "ca.crt")
	keyPath := filepath.Join(*dir, "ca.key")
	if err := checkOverwrite(*force, crtPath, keyPath); err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 1
	}

	ca, err := certgen.NewCA(*org, validity)
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 1
	}
	certPEM, keyPEM, err := ca.PEM()
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 1
	}
	if err := certgen.WriteFile(crtPath, certPEM); err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 1
	}
	if err := certgen.WriteFile(keyPath, keyPEM); err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 1
	}
	fmt.Fprintf(stdout, "CA created: %s, %s\n", crtPath, keyPath)
	return 0
}

func issue(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("issue", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dir := fs.String("dir", ".", "directory holding ca.crt/ca.key")
	name := fs.String("name", "", "service name (CommonName + output filename)")
	dns := fs.String("dns", "", "comma-separated DNS SANs")
	ips := fs.String("ip", "", "comma-separated IP SANs")
	uris := fs.String("uri", "", "comma-separated URI SANs (e.g. spiffe://fleet/agent/athena)")
	usageFlag := fs.String("usage", "both", "certificate usage: both, server, or client")
	out := fs.String("out", "", "output directory (default: --dir)")
	days := fs.Int("days", 825, "validity in days")
	force := fs.Bool("force", false, "overwrite existing NAME.crt/NAME.key")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "issue: unexpected arguments: %s\n", strings.Join(fs.Args(), " "))
		return 2
	}
	opts, err := buildIssueOptions(*name, *dns, *ips, *uris, *usageFlag, *days)
	if err != nil {
		fmt.Fprintln(stderr, "issue:", err)
		return 2
	}
	if *out == "" {
		*out = *dir
	}

	crtPath := filepath.Join(*out, *name+".crt")
	keyPath := filepath.Join(*out, *name+".key")
	if err := checkOverwrite(*force, crtPath, keyPath); err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 1
	}

	ca, err := loadCAFromDir(*dir)
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 1
	}

	certPEM, keyPEM, err := ca.IssueWithOptions(opts)
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 1
	}
	if err := certgen.WriteFile(crtPath, certPEM); err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 1
	}
	if err := certgen.WriteFile(keyPath, keyPEM); err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 1
	}
	fmt.Fprintf(stdout, "issued: %s, %s\n", crtPath, keyPath)
	return 0
}

func renew(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("renew", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dir := fs.String("dir", ".", "directory holding ca.crt/ca.key")
	name := fs.String("name", "", "service name (CommonName + output filename)")
	keyPath := fs.String("key", "", "path to existing private key PEM")
	dns := fs.String("dns", "", "comma-separated DNS SANs")
	ips := fs.String("ip", "", "comma-separated IP SANs")
	uris := fs.String("uri", "", "comma-separated URI SANs")
	usageFlag := fs.String("usage", "both", "certificate usage: both, server, or client")
	out := fs.String("out", "", "output directory (default: --dir)")
	days := fs.Int("days", 825, "validity in days")
	force := fs.Bool("force", false, "overwrite existing NAME.crt")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "renew: unexpected arguments: %s\n", strings.Join(fs.Args(), " "))
		return 2
	}
	if strings.TrimSpace(*keyPath) == "" {
		fmt.Fprintln(stderr, "renew: --key is required")
		return 2
	}
	opts, err := buildIssueOptions(*name, *dns, *ips, *uris, *usageFlag, *days)
	if err != nil {
		fmt.Fprintln(stderr, "renew:", err)
		return 2
	}
	if *out == "" {
		*out = *dir
	}

	crtPath := filepath.Join(*out, *name+".crt")
	if err := checkOverwrite(*force, crtPath); err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 1
	}

	ca, err := loadCAFromDir(*dir)
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 1
	}
	keyPEM, err := os.ReadFile(*keyPath)
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 1
	}
	certPEM, err := ca.RenewWithKey(keyPEM, opts)
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 1
	}
	if err := certgen.WriteFile(crtPath, certPEM); err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 1
	}
	fmt.Fprintf(stdout, "renewed: %s\n", crtPath)
	return 0
}

func revoke(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("revoke", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dir := fs.String("dir", ".", "directory holding ca.crt/ca.key")
	certPath := fs.String("cert", "", "path to certificate PEM to revoke")
	crlPath := fs.String("crl", "", "output CRL path (default: DIR/ca.crl)")
	days := fs.Int("days", 7, "CRL validity in days")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "revoke: unexpected arguments: %s\n", strings.Join(fs.Args(), " "))
		return 2
	}
	if strings.TrimSpace(*certPath) == "" {
		fmt.Fprintln(stderr, "revoke: --cert is required")
		return 2
	}
	validity, err := validateDays(*days)
	if err != nil {
		fmt.Fprintln(stderr, "revoke:", err)
		return 2
	}
	if *crlPath == "" {
		*crlPath = filepath.Join(*dir, "ca.crl")
	}

	ca, err := loadCAFromDir(*dir)
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 1
	}
	certPEM, err := os.ReadFile(*certPath)
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 1
	}
	block, _ := pem.Decode(certPEM)
	if block == nil || block.Type != "CERTIFICATE" {
		fmt.Fprintln(stderr, "error: invalid certificate PEM")
		return 1
	}
	target, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 1
	}
	if !bytes.Equal(target.RawIssuer, ca.Cert.RawSubject) {
		fmt.Fprintln(stderr, "error: certificate issuer does not match CA subject")
		return 1
	}
	if err := target.CheckSignatureFrom(ca.Cert); err != nil {
		fmt.Fprintf(stderr, "error: certificate was not issued by this CA: %v\n", err)
		return 1
	}

	unlock, err := acquireFileLock(*crlPath + ".lock")
	if err != nil {
		fmt.Fprintf(stderr, "error: acquire CRL lock: %v\n", err)
		return 1
	}
	defer unlock()

	var entries []certgen.RevokedCert
	seen := make(map[string]struct{})
	nextNum := big.NewInt(1)
	if existingPEM, err := os.ReadFile(*crlPath); err == nil {
		existingCRL, perr := certgen.ParseCRL(existingPEM, ca.Cert)
		if perr != nil {
			fmt.Fprintf(stderr, "error: existing CRL %s is invalid: %v\n", *crlPath, perr)
			return 1
		}
		if existingCRL.Number != nil && existingCRL.Number.Sign() > 0 {
			nextNum = new(big.Int).Add(existingCRL.Number, big.NewInt(1))
		}
		for _, e := range existingCRL.RevokedCertificateEntries {
			if e.SerialNumber == nil || e.SerialNumber.Sign() <= 0 {
				continue
			}
			k := e.SerialNumber.Text(16)
			if _, ok := seen[k]; !ok {
				seen[k] = struct{}{}
				entries = append(entries, certgen.RevokedCert{
					SerialNumber:   e.SerialNumber,
					RevocationTime: e.RevocationTime,
				})
			}
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		fmt.Fprintln(stderr, "error:", err)
		return 1
	}

	if _, ok := seen[target.SerialNumber.Text(16)]; !ok {
		entries = append(entries, certgen.RevokedCert{
			SerialNumber:   target.SerialNumber,
			RevocationTime: time.Now(),
		})
	}
	crlPEM, err := ca.IssueCRLWithNumber(entries, nextNum, validity)
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 1
	}
	if err := certgen.WriteFile(*crlPath, crlPEM); err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 1
	}
	fmt.Fprintf(stdout, "revoked: %s (serial %s) -> %s\n", *certPath, target.SerialNumber.Text(16), *crlPath)
	return 0
}

// acquireFileLock creates an exclusive lockfile at lockPath (retrying briefly
// if contended) to serialize cross-process CRL updates across platforms.
func acquireFileLock(lockPath string) (func(), error) {
	if err := os.MkdirAll(filepath.Dir(lockPath), 0o700); err != nil {
		return nil, err
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err == nil {
			_ = f.Close()
			return func() { _ = os.Remove(lockPath) }, nil
		}
		if !errors.Is(err, os.ErrExist) {
			return nil, err
		}
		if time.Now().After(deadline) {
			return nil, fmt.Errorf("timed out waiting for lock %s", lockPath)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func loadCAFromDir(dir string) (*certgen.CA, error) {
	caCert, err := os.ReadFile(filepath.Join(dir, "ca.crt"))
	if err != nil {
		return nil, err
	}
	caKey, err := os.ReadFile(filepath.Join(dir, "ca.key"))
	if err != nil {
		return nil, err
	}
	return certgen.LoadCA(caCert, caKey)
}

func buildIssueOptions(name, dns, ips, uris, usageFlag string, days int) (certgen.IssueOptions, error) {
	if err := validateName(name); err != nil {
		return certgen.IssueOptions{}, err
	}
	validity, err := validateDays(days)
	if err != nil {
		return certgen.IssueOptions{}, err
	}
	extKeyUsage, err := parseUsage(usageFlag)
	if err != nil {
		return certgen.IssueOptions{}, err
	}
	var ipList []net.IP
	for _, s := range splitCSV(ips) {
		ip := net.ParseIP(s)
		if ip == nil {
			return certgen.IssueOptions{}, fmt.Errorf("invalid IP SAN %q", s)
		}
		ipList = append(ipList, ip)
	}
	var uriList []*url.URL
	for _, s := range splitCSV(uris) {
		u, perr := url.Parse(s)
		if perr != nil || u.Scheme == "" {
			return certgen.IssueOptions{}, fmt.Errorf("invalid URI SAN %q", s)
		}
		uriList = append(uriList, u)
	}
	return certgen.IssueOptions{
		CommonName:  name,
		DNSNames:    splitCSV(dns),
		IPAddresses: ipList,
		URIs:        uriList,
		Validity:    validity,
		ExtKeyUsage: extKeyUsage,
	}, nil
}

func validateName(name string) error {
	if name == "" {
		return errors.New("--name is required")
	}
	if strings.TrimSpace(name) != name {
		return fmt.Errorf("invalid --name %q: leading or trailing whitespace is not allowed", name)
	}
	if name == "." || name == ".." || strings.ContainsAny(name, "/\\\x00") || filepath.Base(name) != name {
		return fmt.Errorf("invalid --name %q: must be a single filename without path separators", name)
	}
	return nil
}

func validateDays(days int) (time.Duration, error) {
	if days <= 0 {
		return 0, fmt.Errorf("--days must be positive (got %d)", days)
	}
	if days > maxValidityDays {
		return 0, fmt.Errorf("--days exceeds maximum supported validity of %d days (got %d)", maxValidityDays, days)
	}
	return time.Duration(days) * 24 * time.Hour, nil
}

func parseUsage(u string) ([]x509.ExtKeyUsage, error) {
	switch strings.ToLower(strings.TrimSpace(u)) {
	case "both":
		return []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}, nil
	case "server":
		return []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, nil
	case "client":
		return []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, nil
	default:
		return nil, fmt.Errorf("invalid --usage %q (want both, server, or client)", u)
	}
}

func checkOverwrite(force bool, paths ...string) error {
	if force {
		return nil
	}
	for _, p := range paths {
		if _, err := os.Lstat(p); err == nil {
			return fmt.Errorf("refusing to overwrite existing file %s (pass --force to overwrite)", p)
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	return nil
}

func splitCSV(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}
