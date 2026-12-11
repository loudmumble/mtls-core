# mTLS-core

A generic, drop-in mutual-TLS foundation: one private CA, a cert per service, and
ready-made `tls.Config` builders so any service authenticates its peers
cryptographically over an encrypted, integrity-protected channel. Standard
library only — **no external dependencies**. Designed to be swapped into existing
or future projects quickly and correctly, every time.

## Why
A bearer token over plain HTTP is sniffable and replayable on a shared network.
mTLS fixes the root cause: **mutual identity** (both ends present a CA-signed
cert), **confidentiality + integrity** (per-session keys), and — at `MinVersion`
TLS 1.3 on Go ≥1.24 — the **X25519MLKEM768 hybrid key exchange**, i.e.
post-quantum confidentiality (defeats harvest-now-decrypt-later) for free.

> Honest scope: transport confidentiality is post-quantum. Certificate
> **signatures** are ECDSA-P256 (classical) — an acceptable interim, since cert
> forgery is a future threat, not a harvest-now one; swap to ML-DSA when Go's
> PQ-signature tooling matures. A symmetric bearer token (256-bit) remains a fine
> app-layer defense-in-depth *inside* the mTLS tunnel.

## Layout
- `certgen/` — `CA` (`NewCA`, `LoadCA`), `Issue` / `IssueURI` / `IssueWithOptions`, key-preserving `RenewWithKey` / `SignCSR`, `IssueCRL` / `ParseCRL`, atomic `0600` PEM I/O, fingerprints.
- `mtls/` — `LoadCertPool`, `ServerConfig` / `ClientConfig`, hot-reloadable `CertReloader` + `DynamicServerConfig` / `DynamicClientConfig`, `RevocationList` + `WithRevocation`, handshake-time `WithPeerAuthorizer`, and verified `PeerIdentity`.
- `cmd/mtls/` — CLI to bootstrap the CA, issue/renew certs, and publish signed CRLs (all output written atomically with `0600` permissions).

## Quick start (CLI)
```bash
go build -o build/mtls ./cmd/mtls

# 1. Bootstrap the CA once (keep ca.key secret; distribute ca.crt to every peer):
./build/mtls init-ca --org "my-fleet" --dir ./secrets

# 2. Issue a cert per service, with the SANs and optional URI identity it needs:
./build/mtls issue --dir ./secrets --name svc-a \
    --dns localhost,svc-a.internal --ip 127.0.0.1 \
    --uri spiffe://my-fleet/service/svc-a --out ./secrets/svc-a

# 3. Issue a client-only workload cert (no DNS/IP SANs, ClientAuth EKU only):
./build/mtls issue --dir ./secrets --name agent-1 \
    --uri spiffe://my-fleet/agent/agent-1 --usage client --out ./secrets/agent-1

# 4. Routine rotation (reuses existing key, preserves SPKIFingerprint — do NOT use for compromise recovery):
./build/mtls renew --dir ./secrets --name agent-1 \
    --key ./secrets/agent-1/agent-1.key \
    --uri spiffe://my-fleet/agent/agent-1 --usage client \
    --out ./secrets/agent-1 --force

# 5. Compromise recovery: revoke the existing cert BEFORE overwriting it, then issue a new key with `issue --force`:
./build/mtls revoke --dir ./secrets --cert ./secrets/agent-1/agent-1.crt
./build/mtls issue --dir ./secrets --name agent-1 \
    --uri spiffe://my-fleet/agent/agent-1 --usage client \
    --out ./secrets/agent-1 --force
```
Pass `--force` when intentionally rotating/overwriting an existing CA or certificate. Because `mtls revoke` takes a certificate path (and adds its serial to `DIR/ca.crl`), also add the compromised key's `SPKIFingerprint` to each peer's revocation list via `rl.RevokeSPKI(fp)` if any other certificates could share that key.

## Integrate — Go service
```go
caPEM, err := os.ReadFile("ca.crt")
if err != nil { log.Fatal(err) }
pool, err := mtls.LoadCertPool(caPEM)
if err != nil { log.Fatal(err) }
caBlock, _ := pem.Decode(caPEM)
caCert, err := x509.ParseCertificate(caBlock.Bytes)
if err != nil { log.Fatal(err) }

// Hot-reloadable cert + optional revocation list + handshake-time authorizer:
reloader, err := mtls.NewCertReloader("svc.crt", "svc.key")
if err != nil { log.Fatal(err) }

// After each `mtls revoke`, distribute DIR/ca.crl to every peer, verify it
// against caCert with certgen.ParseCRL, and call rl.AddCRL(crl):
rl := mtls.NewRevocationList()
if crlPEM, err := os.ReadFile("ca.crl"); err == nil {
    crl, err := certgen.ParseCRL(crlPEM, caCert)
    if err != nil { log.Fatal(err) }
    if err := rl.AddCRL(crl); err != nil { log.Fatal(err) }
} else if !errors.Is(err, os.ErrNotExist) {
    log.Fatal(err)
}

sc, err := mtls.DynamicServerConfig(
    reloader, pool,
    mtls.WithRevocation(rl),
    mtls.WithPeerAuthorizer(func(id mtls.Identity) error {
        // Authorize on id.URI (or id.SPKIFingerprint) rather than id.Name alone.
        if !strings.HasPrefix(id.URI, "spiffe://my-fleet/") {
            return errors.New("unauthorized peer")
        }
        return nil
    }),
)
if err != nil { log.Fatal(err) }

h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
    id, err := mtls.PeerIdentity(r.TLS)
    if err != nil {
        http.Error(w, "unauthorized", http.StatusUnauthorized)
        return
    }
    _ = id
})
srv := &http.Server{Addr: ":8443", TLSConfig: sc, Handler: h}
log.Fatal(srv.ListenAndServeTLS("", ""))

// Outbound client (serverName must match a SAN on the peer's cert;
// pass "" when sharing an http.Client across multiple peer hosts):
cc, err := mtls.DynamicClientConfig(reloader, pool, "peer-host", mtls.WithRevocation(rl))
if err != nil { log.Fatal(err) }
client := &http.Client{Transport: &http.Transport{TLSClientConfig: cc}}
```
For static (non-reloading) setups, `mtls.ServerConfig` and `mtls.ClientConfig` remain available and can also be composed via `mtls.ApplyOptions`.

## Integrate — other languages (same CA / PEMs)
The CA and certs are plain PEM, so non-Go services use their stdlib TLS:
- **Python:** `ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)` → `load_cert_chain(svc.crt,
  svc.key)`, `load_verify_locations(ca.crt)`, `verify_mode = ssl.CERT_REQUIRED`;
  the client side mirrors with a client context + `check_hostname`.
- **Node:** `https.createServer({cert, key, ca, requestCert:true,
  rejectUnauthorized:true})`; outbound `new https.Agent({cert, key, ca})`.

> Note: Go ≥1.24 peers negotiate `X25519MLKEM768` hybrid post-quantum key
> exchange **by default** (it is disabled if `GODEBUG=tlsmlkem=0` is set or
> `CurvePreferences` omits it); non-Go peers negotiate it when their underlying
> TLS stack (e.g. OpenSSL ≥3.5) supports and enables `X25519MLKEM768`,
> otherwise falling back to classical TLS 1.3 `X25519`.

## Verify
`go build ./... && go vet ./... && go test -race ./...` — proves real mutual
TLS 1.3 handshakes (including `X25519MLKEM768` hybrid PQ key exchange),
verified channel-binding via `PeerIdentity`, key-preserving renewals & CSR
signing, X.509 CRL / SPKI revocation, zero-downtime `CertReloader`, and CLI
safety checks.

## Security notes
- `ca.key` is the root of trust — store it locked (0600), ideally offline; it is
  gitignored here and must never be committed.
- All generated files (`.crt`, `.key`, `.crl`) are written atomically with
  `0600` permissions.
- Authorize peers using `Identity.URI` (or `Identity.SPKIFingerprint`), not
  `Identity.Name` alone, whenever multiple trust domains or URI path prefixes
  share a CA.
- Rotate leaf certs on a schedule (`mtls renew --force` to preserve SPKI pins,
  or `mtls issue --force` to rotate keys) and trigger `CertReloader.Reload()`.
- Use `--usage client` for client-only workloads so they cannot serve TLS.
- mTLS authenticates; still bind services only to the interfaces they need.
