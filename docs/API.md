# skvault API (v1, prototype)

All endpoints except `GET /healthz` need `Authorization: Bearer <principal token>`. Responses are `Cache-Control: no-store`. Request bodies are JSON, limited to 1 MiB, unknown fields are rejected.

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
- there is no lease yet for this `(authorization_id, secret_name)` (409 otherwise; a token can never be re-read).

The lease binds `skill_digest = artifact_digest` (the tree digest), `run_id`, `authorization_id`, `decision_id`, `tenant`, the optional domain, and expires at `min(now + ttl, authorization.expires_at)`. `max_uses` defaults to 1 and may not exceed the authorization's `max_uses`. Response `201`: `{"lease": {...}, "token": "skv_..."}`. The token is shown once; only its SHA-256 is stored.

### `POST /v1/redeem` (runner)

```json
{"token": "skv_...", "skill_digest": "sha256:<tree digest skrun computed>", "run_id": "...", "domain": "api.github.com"}
```

Succeeds only if the lease is not revoked, not expired, `skill_digest` equals the bound digest, `run_id` equals the bound run, `domain` equals the bound domain when the lease has one (omitting it is a denial, never a wildcard) and uses remain. The check, the use-count increment and its persistence are one atomic step. Response `200`: `{"lease_id", "secret_name", "value_b64", "remaining_uses"}`. Denials are `403 {"error":"lease denied","reason":"unknown_token|revoked|expired|digest_mismatch|run_mismatch|domain_not_allowed|uses_exhausted"}` and are audited without the token. If the secret cannot be read or the audit record cannot be written, the use is refunded and the value is not delivered (503).

### `POST /v1/leases/{id}/revoke` and `POST /v1/revocations` (revoker, admin)

`{"reason": "..."}` revokes one lease. `/v1/revocations` takes `{"artifact_digest"?, "authorization_id"?, "run_id"?, "reason"}` (at least one field; all given fields must match) and revokes every matching lease: this is how a skgate revocation or quarantine of an artifact is propagated. Nothing in skvault polls skgate yet; the caller (operator, orchestrator, a future watcher) must call it.

### `PUT /v1/secrets/{name}` (admin), `GET /v1/secrets` (admin: names only)

`{"value_b64": "<canonical base64>"}`. Names match `^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$`, values 1 byte to 64 KiB.

### `GET /v1/leases`, `GET /v1/leases/{id}`, `GET /v1/audit?after=N&limit=M`, `GET /v1/audit/verify` (auditor, admin)

`/v1/audit/verify` returns `{"ok": true, "events": N, "head_hash": "..."}` or `{"ok": false, "error": "..."}`.

## Audit chain

`audit.jsonl` (0600), one event per line: `seq, timestamp, action (ISSUE|ACCESS|REVOKE|SECRET_PUT|DENIED), principal, lease_id, authorization_id, run_id, skill_digest, secret_name, details, prev_hash, hash` with `hash = SHA-256("skvault.audit.v1\n" || JSON of the event with empty hash)`. Never contains secret values or tokens. `skvault audit verify --file F` checks the chain offline; `--head-seq N --head-hash H` additionally pins the head, which is the only way to detect truncation of the tail or a consistent rewrite of the file. Store the head outside the vault host (for example in the ADP evidence store) after each audit review.

## Key set (`--gate-keys`)

A single line with a hex Ed25519 public key, or
`{"keys":[{"key_id":"sha256:<hex>","public_key_hex":"<hex>","not_before":"RFC3339","not_after":"RFC3339","revoked":false}]}` (same shape as skrun's `--skgate-key-file`).

## Files in `--dir`

`secrets.json` (encrypted, 0600), `leases.json` (0600, with a `leases.json.lock` process lock: a second server on the same directory is refused), `audit.jsonl` (0600).
