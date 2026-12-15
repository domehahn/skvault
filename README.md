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
| Persistent lease store (atomic file, 0600, process lock), tokens stored only as SHA-256 | implemented; single-node file store, **not** SQLite/PostgreSQL (M-V1 follow-up) |
| Authenticated server: bearer principals with separated roles (issuer, runner, revoker, auditor, admin), TLS, optional mandatory mTLS (`--client-ca`), non-loopback listener refused without TLS | implemented; mTLS is transport-level only (principal is still chosen by token, not by certificate) |
| Lease validation across processes and restarts | implemented and tested with real separate processes |
| Persisted hash-chained audit log (`skvault audit verify`, `GET /v1/audit/verify`), server refuses to start on a broken chain, operations fail closed when the audit write fails | implemented; tail truncation is only detectable against an externally pinned head |
| Secret store with per-secret random salt, HKDF-SHA256 keys, AES-256-GCM with the secret name as AAD; master key from a key file or Argon2id from a passphrase | implemented; master key lives in server memory, no HSM/KMS, **no OpenBao backend yet** |
| Leases bound to a verified skgate execution authorization (`skgate.execution-authorization/v1`, Ed25519 DSSE, pinned key set, `runtime_policy.allowed_secrets`) | implemented against skgate main (`5757e9db`) docs and code |
| Revocation propagation from skgate | endpoint only (`POST /v1/revocations`); **nothing polls skgate** for revoked/quarantined status yet |
| skrun client | `pkg/client` (`Provider.GetSecret`) exists; **skrun does not use it yet** (no skrun change in this repo) |
| Signing-key custody (M-V4) | **not implemented and out of scope**; the plan recommends OpenBao Transit |
| Rate limiting, lockout of repeated bad tokens, HA, backup/restore tooling | **not implemented** |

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
- [SECURITY.md](SECURITY.md): threat model, what is and is not protected.

## Removed

`skvault encrypt` (fixed salt, one SHA-256 round, passphrase on the command line) and the in-process `lease create --skill` (the printed token could never be validated by any other process) were removed.

## Development

```bash
go test -race ./...
python3 scripts/mutation_check.py   # breaks each security guard in turn; every mutant must be killed
```
