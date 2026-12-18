# Changelog

## Unreleased: WP7 (revocation feed, OpenBao, certificate principals, audit anchors, lockout)

Supply-chain inventory WP7. Closes E07-R027 (lease side) and the custody part of E07-R019 for skvault.

### Added

- **skgate revocation feed.** `pkg/revocation` follows skgate's signed feed through `github.com/domehahn/skgate/pkg/revfeed`, a Go module
  dependency pinned to skgate commit `c6fcb7d3`. The feed is verified with the pinned decision key, the gate id, production, the nonce, freshness
  and the hash chain. The verified state is persisted with mode 0600. After every sync, skvault revokes the outstanding leases whose tree digest,
  package digest or authorization signing key (`key:<id>`) is revoked or quarantined, with skgate's environment and tenant rules. The new audit
  actions are `REVOCATION_FEED`, `REVOCATION_FEED_REFUSED` and `REVOKE` by `skgate-revocation-feed`. A rollback, gap, fork, forged, foreign or
  stale page is refused and leaves the state unchanged.
- **Fail-closed redeem and issue.** The revocation state is checked under the lease lock at redeem and before issue. While no sync has been
  verified within `--feed-max-age`, both answer 503 `revocation_state_unknown` and consume nothing. A revoked or quarantined lease gets 403
  `revoked` and is revoked on the spot.
- **OpenBao.** `pkg/openbao` is a client for KV v2 and Transit: https only (plain http only to loopback), no redirects, bounded answers.
  `secretstore.KVStore` keeps the records in KV v2. `secretstore.TransitSealer` encrypts with a fresh data key per write and wraps the data key
  with Transit (envelope encryption), so skvault holds no long-lived key. `secretstore.OpenTransit` does the same for the file store. The new
  `secretstore.Backend` interface sits behind the API.
- **Principal from the mTLS client certificate.** Principals take `cert_identity` (`uri:`, `dns:` or `cn:`) and an optional `cert_sha256`
  pin. A token and a certificate of different principals are refused. A certificate-bound principal is never authenticated by its token alone,
  and a principal configured with both must present both.
- **Audit-head anchors.** `pkg/anchor` adds the new DSSE payload type `application/vnd.skvault.audit-head.v1+json` (see `docs/AUDIT_ANCHOR.md`),
  signed through OpenBao Transit (or a file key in development) and appended to a sink the operator pins. Anchors chain to each other.
  `skvault audit verify --anchors --anchor-key` detects tail truncation and a consistent rewrite. A server whose log no longer contains an
  anchored head refuses to start.
- **Rate limit and lockout.** `pkg/ratelimit` adds a per-principal redeem token bucket (429 `rate_limited`) and a lockout after repeated
  failed redemptions (429 `locked_out`, audited as `LOCKOUT`). Three binding failures on one lease revoke the lease. Repeated authentication
  failures lock out the address.
- **`--production`** refuses a configuration without all of the following (`docs/PRODUCTION.md`): TLS with mandatory client certificates,
  certificate principals, OpenBao KV with Transit-wrapped keys, the revocation feed of a production gate, and Transit-signed anchors.
  `--master-key-file` and `--passphrase-env` are refused. `api.Config.ValidateProduction` enforces the same rules inside the server.
- **`pkg/treedigest`.** One check for the tree-digest format `sha256:<64 lowercase hex>` (skillspec `docs/tree-digest.md`). It applies to
  `artifact_digest` and `package_digest` of authorizations, lease issue, redeem (refused before lookup) and `POST /v1/revocations`.
- `GET /v1/revocation-feed` (auditor, admin); `skvault keygen anchor`; `GET /v1/secrets` reports the backend and its key protection.
- Tests:
  - opt-in real OpenBao tests (`SKVAULT_TEST_OPENBAO_ADDR`, `SKVAULT_TEST_OPENBAO_TOKEN`), plus an always-on loopback stub (`internal/obstub`);
  - a stub skgate feed with hostile modes (`internal/testkit/feed.go`);
  - an mTLS CA kit;
  - a production end-to-end test of the binary;
  - 35 new mutants in `scripts/mutation_check.py`.

### Changed

- `pkg/client` sends no `Authorization` header when it has no token (certificate-only principal). CLI client commands accept
  `--client-cert/--client-key` without `--token-env`.
- `POST /v1/redeem` with a malformed `skill_digest` is refused before any lease lookup. The answer is still 403 `digest_mismatch`, and the audit
  record names the format.
- CI sets `GOPRIVATE=github.com/domehahn/skgate`, because the pinned skgate pseudo-version is not in the public module proxy.

### Compatibility

- skrun `internal/secret/skvault.go` works unchanged (`docs/SKRUN_PROVIDER.md`). In production, the runner principal needs `cert_identity`
  plus `token_sha256`, because skrun always sends its token.
- Existing data directories open unchanged: master-key and passphrase stores, leases and audit logs.
