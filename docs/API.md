# skvault API (v1, prototype)

All endpoints except `GET /healthz` need an authenticated principal. A principal is identified by one of:

* a verified mTLS client certificate (`cert_identity` in the principals file);
* `Authorization: Bearer <principal token>`;
* both.

`--production` requires the certificate. See [PRODUCTION.md](PRODUCTION.md) for the rules. Responses are `Cache-Control: no-store`. Request
bodies are JSON, limited to 1 MiB, and unknown fields are rejected.

Authentication failures answer 401. Their message names the rule that failed: no certificate principal, certificate and token of different
principals, missing second factor, or a certificate-bound principal without its certificate. Repeated authentication failures from one address
answer 429 `locked_out`.

## Roles

| Role | May | May not |
| --- | --- | --- |
| `issuer` | `POST /v1/leases` | redeem, revoke, read audit |
| `runner` | `POST /v1/redeem` (the only operation that returns a secret value) | issue, revoke, read |
| `revoker` | revoke leases | issue, redeem, store secrets |
| `auditor` | read leases (no tokens) and the audit chain | change anything |
| `admin` | store secrets, revoke, read leases and audit | **redeem** (an admin cannot read a secret back), issue |

## Operations

### `POST /v1/leases` (issuer)

```json
{"signed_authorization": {"payloadType": "...", "payload": "<base64>", "signatures": [{"keyid": "...", "sig": "<base64>"}]},
 "secret_name": "GITHUB_TOKEN", "allowed_domain": "api.github.com", "ttl_seconds": 300, "max_uses": 1}
```

`signed_authorization` is the DSSE envelope skgate returns from `POST /api/v1/execution-authorizations`
(payload type `application/vnd.skgate.execution-authorization.v1+json`, schema `skgate.execution-authorization/v1`). skvault verifies it exactly like skrun does and issues only if:

- the signature is Ed25519 over `PAE(payloadType, payload)` from a key in `--gate-keys` (not revoked, inside its validity window now and at `issued_at`, `key_id = sha256:<hex of public key>`, payload `key_id` names the same key); canonical base64; no duplicate or unknown members;
- `audience` is `skrun`, `schema_version` matches, lifetime at most 1 h, not expired, not issued in the future, `max_uses` 1..10, `runtime_policy.artifact_digest == artifact_digest`;
- `environment` equals the environment the vault serves (`--environment`);
- `secret_name` is in `runtime_policy.allowed_secrets` and exists in the store;
- there is no lease yet for this `(authorization_id, secret_name)` (409 otherwise; a token can never be re-read);
- `artifact_digest` and `package_digest` (when present) are `sha256:<64 lowercase hex>` (skillspec `docs/tree-digest.md`);
- with a revocation feed: the state is current (503 otherwise) and neither the tree digest, the package digest nor `key:<signing key id>` is
  revoked or quarantined for the authorization's environment and tenant (403 otherwise).

The lease binds `skill_digest = artifact_digest` (the tree digest), `package_digest`, the signing key id, `run_id`, `authorization_id`, `decision_id`, `tenant`, the optional domain, and expires at `min(now + ttl, authorization.expires_at)`. `max_uses` defaults to 1 and may not exceed the authorization's `max_uses`. Response `201`: `{"lease": {...}, "token": "skv_..."}`. The token is shown once; only its SHA-256 is stored.

### `POST /v1/redeem` (runner)

```json
{"token": "skv_...", "skill_digest": "sha256:<tree digest skrun computed>", "run_id": "...", "domain": "api.github.com"}
```

Succeeds only if the lease is not revoked, not expired, `skill_digest` equals the bound digest, `run_id` equals the bound run, `domain` equals the bound domain when the lease has one (omitting it is a denial, never a wildcard) and uses remain. The check, the use-count increment and its persistence are one atomic step. Response `200`: `{"lease_id", "secret_name", "value_b64", "remaining_uses"}`. Denials are `403 {"error":"lease denied","reason":"unknown_token|revoked|expired|digest_mismatch|run_mismatch|domain_not_allowed|uses_exhausted"}` and are audited without the token. A `skill_digest` that is not `sha256:<64 lowercase hex>` is refused before any lease is looked up (403 `digest_mismatch`; the audit record says it was the format). If the secret cannot be read or the audit record cannot be written, the use is refunded and the value is not delivered (503).

With a revocation feed (always in production) the check of the skgate revocation state runs under the lease lock, after every binding matched:

| answer | when | use consumed |
|---|---|---|
| 403 `revoked` | the lease's tree digest, package digest or signing key is revoked or quarantined; the lease is revoked on the spot and both are audited | no |
| 503 `revocation_state_unknown` | no verified feed sync within `--feed-max-age` (or none since start) | no (retryable) |

Rate limit and lockout (per principal):

| answer | when |
|---|---|
| 429 `rate_limited` | over `--redeem-rate` / `--redeem-burst` |
| 429 `locked_out` | `--lockout-failures` failed redemptions within `--lockout-window`; lasts `--lockout-duration`; `Retry-After` set |

Three binding failures on one lease revoke it.

### `POST /v1/leases/{id}/revoke` and `POST /v1/revocations` (revoker, admin)

`{"reason": "..."}` revokes one lease. `/v1/revocations` takes `{"artifact_digest"?, "authorization_id"?, "run_id"?, "reason"}` (at least one field; all given fields must match; `artifact_digest` must be `sha256:<64 lowercase hex>`) and revokes every matching lease. skgate revocations and quarantines reach skvault on their own through the signed revocation feed (`--feed-url`, see [PRODUCTION.md](PRODUCTION.md)); this endpoint remains for operators and for cancelling a run.

### `GET /v1/revocation-feed` (auditor, admin)

`{"configured": true, "status": {"gate_id", "head", "head_hash", "records_in_force", "synced_at", "current", "last_error"}}`.

### `PUT /v1/secrets/{name}` (admin), `GET /v1/secrets` (admin: names only)

`{"value_b64": "<canonical base64>"}`. `GET /v1/secrets` also reports `{"backend": {"backend": "file|openbao-kv", "key_protection": "master-key|passphrase|openbao-transit"}}`. Names match `^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$`, values 1 byte to 64 KiB.

### `GET /v1/leases`, `GET /v1/leases/{id}`, `GET /v1/audit?after=N&limit=M`, `GET /v1/audit/verify` (auditor, admin)

`/v1/audit/verify` returns `{"ok": true, "events": N, "head_hash": "..."}` or `{"ok": false, "error": "..."}`.

## Audit chain

`audit.jsonl` (0600), one event per line: `seq, timestamp, action (ISSUE|ACCESS|REVOKE|SECRET_PUT|DENIED|REVOCATION_FEED|REVOCATION_FEED_REFUSED|LOCKOUT), principal, lease_id, authorization_id, run_id, skill_digest, secret_name, details, prev_hash, hash` with `hash = SHA-256("skvault.audit.v1\n" || JSON of the event with empty hash)`. Never contains secret values or tokens. `skvault audit verify --file F` checks the chain offline; `--head-seq N --head-hash H` additionally pins the head, which is the only way to detect truncation of the tail or a consistent rewrite of the file. Store the head outside the vault host (for example in the ADP evidence store) after each audit review, or let the server do it: signed audit-head anchors (`--anchor-file`, [AUDIT_ANCHOR.md](AUDIT_ANCHOR.md)) are checked with `skvault audit verify --file F --anchors A --anchor-key K`.

## Key set (`--gate-keys`)

A single line with a hex Ed25519 public key, or
`{"keys":[{"key_id":"sha256:<hex>","public_key_hex":"<hex>","not_before":"RFC3339","not_after":"RFC3339","revoked":false}]}` (same shape as skrun's `--skgate-key-file`).

## Files in `--dir`

`secrets.json` (encrypted, 0600; absent with `--secret-backend openbao-kv`), `revocation-feed-state.json` (verified feed state, 0600), `leases.json` (0600, with a `leases.json.lock` process lock: a second server on the same directory is refused), `audit.jsonl` (0600).
