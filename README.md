# skvault

[![CI](https://github.com/domehahn/skvault/actions/workflows/ci.yml/badge.svg)](https://github.com/domehahn/skvault/actions/workflows/ci.yml)
[![Go Report Card](https://goreportcard.com/badge/github.com/domehahn/skvault)](https://goreportcard.com/report/github.com/domehahn/skvault)
[![Go Reference](https://pkg.go.dev/badge/github.com/domehahn/skvault.svg)](https://pkg.go.dev/github.com/domehahn/skvault)
[![Go Version](https://img.shields.io/github/go-mod/go-version/domehahn/skvault)](https://github.com/domehahn/skvault/blob/main/go.mod)
[![License](https://img.shields.io/badge/License-MIT-blue.svg)](https://github.com/domehahn/skvault/blob/main/LICENSE)
[![Status](https://img.shields.io/badge/Status-Prototype-orange.svg)](https://github.com/domehahn/skvault#maturity)

`skvault` is a **lease broker for skill runtime secrets**. An orchestrator presents a signed skgate execution authorization and receives a short-lived, single-purpose lease token for one named secret; the sandbox runner (skrun) exchanges the token for the secret value at the start of a run. A lease is bound to the authorized artifact tree digest, the run id, the authorization id, optionally one egress domain, an expiry that never outlives the authorization, and a use count.

## Maturity

**Prototype, not production-ready.** It has not been deployed, reviewed externally, load-tested or integrated with skrun or ADP yet.

| Capability | State |
| --- | --- |
| Persistent lease store (atomic file, 0600, process lock), tokens stored only as SHA-256 | implemented; single-node file store, **not** SQLite/PostgreSQL, no HA |
| Authenticated server: separated roles (issuer, runner, revoker, auditor, admin), TLS, mandatory mTLS (`--client-ca`), non-loopback listener refused without TLS | implemented |
| Principal from the verified mTLS client certificate (`cert_identity`, optional pin, token as second factor) | implemented; required with `--production` |
| Lease validation across processes and restarts | implemented and tested with real separate processes |
| Persisted hash-chained audit log, fail-closed writes | implemented |
| Signed audit-head anchors (`application/vnd.skvault.audit-head.v1+json`, OpenBao Transit key) to an operator-pinned sink; offline verification detects truncation and rewrite | implemented (`docs/AUDIT_ANCHOR.md`); shipping the sink off-host is the operator's job |
| Secrets in OpenBao KV v2, per-secret data keys wrapped by OpenBao Transit (envelope encryption, no long-lived key in skvault) | implemented; tested against a stub always and against a real OpenBao (dev container) opt-in |
| Development secret store (file, master key file or Argon2id passphrase) | implemented; refused with `--production` |
| Leases bound to a verified skgate execution authorization (Ed25519 DSSE, pinned key set, `runtime_policy.allowed_secrets`, tree digest `sha256:<64 lowercase hex>`) | implemented |
| Revocation propagation from skgate: signed revocation feed (`pkg/revfeed`), lease sweep, fail-closed redeem/issue on a stale state | implemented (`docs/PRODUCTION.md`); `evidence:`/`evaluation:`/`approval:` identifiers are not mapped to leases |
| Rate limiting and lockout on redeem and authentication failures | implemented; in memory, per process |
| skrun client | `pkg/client` and skrun's own `SkvaultProvider` are wire-compatible (`docs/SKRUN_PROVIDER.md`) |
| skgate decision key set from the skgate trust registry | **not implemented**: `--gate-keys` is still an operator-pinned list |
| HA, backup/restore tooling, external review, deployment | **not done** |

## Quick start (development)

```bash
go install github.com/domehahn/skvault/cmd/skvault@latest

skvault keygen master --out master.key                 # 32 random bytes, mode 0600
skvault principal new --name orchestrator --role issuer # prints a token once + the principals entry
skvault principal new --name skrun        --role runner
skvault principal new --name ops          --role admin
# put the three "principal" entries into principals.json  {"principals":[...]}  (mode 0600)
# gate.pub holds the hex Ed25519 public key of skgate's decision key (or a key set, see docs/API.md)

skvault serve --dir ./data --environment prod --principals principals.json --gate-keys gate.pub \
              --master-key-file master.key --listen 127.0.0.1:8443

SKV_ADMIN=...  printf '%s' "$VALUE" | skvault secret put --server http://127.0.0.1:8443 --token-env SKV_ADMIN --name GITHUB_TOKEN
SKV_ISSUER=... skvault lease create --server http://127.0.0.1:8443 --token-env SKV_ISSUER \
              --authorization authorization.json --secret GITHUB_TOKEN
```

Tokens are read from environment variables, never from flags. Secrets are read from stdin. Anything other than loopback needs `--tls-cert/--tls-key`.

## Documents

- [docs/API.md](docs/API.md): endpoints, roles, authorization checks, audit format, key set format.
- [docs/SKRUN_PROVIDER.md](docs/SKRUN_PROVIDER.md): the contract skrun implements against `pkg/client` (skrun is not changed by this repository).
- [docs/PRODUCTION.md](docs/PRODUCTION.md): `--production`, certificate principals, OpenBao setup and policy, revocation feed, rate limit and lockout.
- [docs/AUDIT_ANCHOR.md](docs/AUDIT_ANCHOR.md): the signed audit-head anchor format and its verification.
- [CHANGELOG.md](CHANGELOG.md).
- [SECURITY.md](SECURITY.md): threat model, what is and is not protected.

## Removed

`skvault encrypt` (fixed salt, one SHA-256 round, passphrase on the command line) and the in-process `lease create --skill` (the printed token could never be validated by any other process) were removed.

## Development

```bash
go test -race ./...
python3 scripts/mutation_check.py   # breaks each security guard in turn; every mutant must be killed
```
