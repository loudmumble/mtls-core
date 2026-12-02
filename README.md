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
- `certgen/` — `CA` (create/load with key-pair & CA validation), `Issue` / `IssueURI` / `IssueWithOptions`, atomic 0600 PEM I/O, fingerprints.
- `mtls/` — `LoadCertPool`, `ServerConfig` (`RequireAndVerifyClientCert`), `ClientConfig`, and `PeerIdentity` (verified channel-binding).
- `cmd/mtls/` — CLI to bootstrap the CA and issue certs (PEM for any language).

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
```
Pass `--force` when intentionally rotating/overwriting an existing CA or certificate.

## Integrate — Go service
```go
caPEM, err := os.ReadFile("ca.crt")
if err != nil { log.Fatal(err) }
pool, err := mtls.LoadCertPool(caPEM)
if err != nil { log.Fatal(err) }

crt, err := os.ReadFile("svc.crt")
if err != nil { log.Fatal(err) }
key, err := os.ReadFile("svc.key")
if err != nil { log.Fatal(err) }

// inbound server with channel-bound peer identity:
sc, err := mtls.ServerConfig(crt, key, pool)
if err != nil { log.Fatal(err) }
h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
    id, err := mtls.PeerIdentity(r.TLS)
    if err != nil {
        http.Error(w, "unauthorized", http.StatusUnauthorized)
        return
    }
    // Authorize on id.URI (or id.SPKIFingerprint) rather than id.Name alone.
    _ = id
})
srv := &http.Server{Addr: ":8443", TLSConfig: sc, Handler: h}
log.Fatal(srv.ListenAndServeTLS("", ""))

// outbound client (serverName must match a SAN on the peer's cert):
cc, err := mtls.ClientConfig(crt, key, pool, "peer-host")
if err != nil { log.Fatal(err) }
client := &http.Client{Transport: &http.Transport{TLSClientConfig: cc}}
```

## Integrate — other languages (same CA / PEMs)
The CA and certs are plain PEM, so non-Go services use their stdlib TLS:
- **Python:** `ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)` → `load_cert_chain(svc.crt,
  svc.key)`, `load_verify_locations(ca.crt)`, `verify_mode = ssl.CERT_REQUIRED`;
  the client side mirrors with a client context + `check_hostname`.
- **Node:** `https.createServer({cert, key, ca, requestCert:true,
  rejectUnauthorized:true})`; outbound `new https.Agent({cert, key, ca})`.

## Verify
`go build ./... && go vet ./... && go test -race ./...` — proves real mutual
TLS 1.3 handshakes (including `X25519MLKEM768` hybrid PQ key exchange),
verified channel-binding via `PeerIdentity`, X.509 profile & CA validation, and
CLI safety checks.

## Security notes
- `ca.key` is the root of trust — store it locked (0600), ideally offline; it is
  gitignored here and must never be committed.
- Authorize peers using `Identity.URI` (or `Identity.SPKIFingerprint`), not
  `Identity.Name` alone, whenever multiple trust domains or URI path prefixes
  share a CA.
- Rotate leaf certs on a schedule (`--days`, `--force`); re-issue and restart the service.
- Use `--usage client` for client-only workloads so they cannot serve TLS.
- mTLS authenticates; still bind services only to the interfaces they need.
