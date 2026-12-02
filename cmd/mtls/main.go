// Command mtls bootstraps a fleet CA and issues per-service certificates for
// mTLS-core. The output is plain PEM, usable from any language (Go imports the
// packages directly; Python/Node load the .crt/.key files).
//
//	mtls init-ca --org NAME --dir DIR [--days 3650] [--force]
//	mtls issue   --dir DIR --name NAME [--dns a,b] [--ip <ip-list>] [--uri spiffe://fleet/agent/NAME] [--usage both|server|client] [--out DIR] [--days 825] [--force]
package main

import (
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"io"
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
        Issue NAME.crt / NAME.key signed by the CA in DIR.`)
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
	if err := validateName(*name); err != nil {
		fmt.Fprintln(stderr, "issue:", err)
		return 2
	}
	validity, err := validateDays(*days)
	if err != nil {
		fmt.Fprintln(stderr, "issue:", err)
		return 2
	}
	extKeyUsage, err := parseUsage(*usageFlag)
	if err != nil {
		fmt.Fprintln(stderr, "issue:", err)
		return 2
	}
	if *out == "" {
		*out = *dir
	}

	var ipList []net.IP
	for _, s := range splitCSV(*ips) {
		ip := net.ParseIP(s)
		if ip == nil {
			fmt.Fprintf(stderr, "issue: invalid IP SAN %q\n", s)
			return 2
		}
		ipList = append(ipList, ip)
	}

	var uriList []*url.URL
	for _, s := range splitCSV(*uris) {
		u, perr := url.Parse(s)
		if perr != nil || u.Scheme == "" {
			fmt.Fprintf(stderr, "issue: invalid URI SAN %q\n", s)
			return 2
		}
		uriList = append(uriList, u)
	}

	crtPath := filepath.Join(*out, *name+".crt")
	keyPath := filepath.Join(*out, *name+".key")
	if err := checkOverwrite(*force, crtPath, keyPath); err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 1
	}

	caCert, err := os.ReadFile(filepath.Join(*dir, "ca.crt"))
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 1
	}
	caKey, err := os.ReadFile(filepath.Join(*dir, "ca.key"))
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 1
	}
	ca, err := certgen.LoadCA(caCert, caKey)
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 1
	}

	certPEM, keyPEM, err := ca.IssueWithOptions(certgen.IssueOptions{
		CommonName:  *name,
		DNSNames:    splitCSV(*dns),
		IPAddresses: ipList,
		URIs:        uriList,
		Validity:    validity,
		ExtKeyUsage: extKeyUsage,
	})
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
