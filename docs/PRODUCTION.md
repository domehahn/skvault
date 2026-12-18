# Production mode (`skvault serve --production`)

`--production` refuses every development configuration before it reads a key. Each refusal names what is missing.

| requirement | flags | refused |
|---|---|---|
| TLS with mandatory client certificates | `--tls-cert`, `--tls-key`, `--client-ca` | no TLS, or TLS without `--client-ca` |
| the principal comes from the client certificate | every principal has `cert_identity` | a principal without `cert_identity` (bearer-only) |
| secrets in OpenBao KV v2 | `--secret-backend openbao-kv`, `--kv-mount`, `--kv-prefix` | `--secret-backend file` |
| no long-lived key in skvault: per-secret data keys wrapped by OpenBao Transit | `--transit-key`, `--transit-mount` | `--master-key-file`, `--passphrase-env` |
| the skgate signed revocation feed, production gate only | `--feed-url`, `--feed-gate-id` (and `--feed-key-id` if `--gate-keys` holds several valid keys) | no feed. A feed page of a non-production gate is refused at every sync, so the state stays unknown and every redeem answers 503 |
| audit-head anchors signed through OpenBao Transit | `--anchor-file`, `--anchor-transit-key` | no anchors, or `--anchor-key-file` |

`api.Config.ValidateProduction` enforces the same rules again inside the server, so a configuration built in code cannot skip them.

The OpenBao token comes from `--openbao-token-file` (mode 0600) or `SKVAULT_OPENBAO_TOKEN`. The skgate feed token comes from `--feed-token-file`
(mode 0600). Neither is ever accepted as a flag value. OpenBao and skgate must be reached over https. Plain http is accepted only to a
loopback address, for example a local agent.

## Principals (`--principals`)

```json
{"principals": [
  {"name": "orchestrator", "role": "issuer", "cert_identity": "uri:spiffe://chain/orchestrator"},
  {"name": "skrun",        "role": "runner", "cert_identity": "uri:spiffe://chain/skrun", "cert_sha256": "<optional pin of the leaf DER>"},
  {"name": "ops",          "role": "admin",  "cert_identity": "cn:ops", "token_sha256": "<optional second factor>"}
]}
```

`cert_identity` takes one of three forms: `uri:<URI SAN>` (for example a SPIFFE id), `dns:<DNS SAN>` or `cn:<subject common name>`. A
certificate is used only when the TLS stack verified it against `--client-ca`.

The rules:

* A certificate that matches no principal is refused. So is a certificate that matches two principals.
* A bearer token sent with a certificate must belong to the same principal. Otherwise the request gets 401 `the bearer token and the client certificate name different principals`.
* A principal configured with both a certificate and a token must present both.
* A principal bound to a certificate is never authenticated by its token alone. This holds outside production too.

## OpenBao setup

```bash
bao secrets enable -path=transit transit
bao write -f transit/keys/skvault-wrap type=aes256-gcm96      # wraps data keys
bao write -f transit/keys/skvault-anchor type=ed25519         # signs audit anchors
# KV v2 at secret/ (default in dev mode; otherwise: bao secrets enable -path=secret kv-v2)
```

Least-privilege policy for skvault's token:

```hcl
path "secret/data/skvault/prod/*"     { capabilities = ["create", "update", "read"] }
path "secret/metadata/skvault/prod"   { capabilities = ["list"] }
path "transit/encrypt/skvault-wrap"   { capabilities = ["update"] }
path "transit/decrypt/skvault-wrap"   { capabilities = ["update"] }
path "transit/keys/skvault-wrap"      { capabilities = ["read"] }
path "transit/sign/skvault-anchor"    { capabilities = ["update"] }
path "transit/keys/skvault-anchor"    { capabilities = ["read"] }
```

A record in KV is `{schema, protection, wrapped_key, ciphertext}`. The ciphertext is AES-256-GCM under a fresh random data key, with
`skvault/secret/envelope/v1\0<name>` as associated data. The data key is wrapped by Transit. Reading a secret therefore needs both KV read and
Transit decrypt. Revoking skvault's token stops every read immediately. A record moved to another name, or given another record's wrapped key,
does not open.

A Transit key rotation (`bao write -f transit/keys/skvault-wrap/rotate`) needs no restart for wrapping: old records keep decrypting with their
version. The anchor key version is pinned at start, so after rotating it, restart skvault and add the new public key to the verifier's
`anchor.pub`.

## Revocation feed

skvault polls `GET <feed-url>/api/v1/revocations/feed` every `--feed-interval` (default 15 s). It verifies each page with skgate's
`pkg/revfeed`: the decision key pinned from `--gate-keys`, the gate id, production, the nonce, freshness, and the sequence and hash chain. It
persists the state to `<dir>/revocation-feed-state.json` (mode 0600).

After every successful sync, skvault revokes every outstanding lease that rests on a revoked or quarantined identifier, with skgate's
environment and tenant rules. The identifiers are:

* the tree digest;
* the package digest of the authorization;
* `key:<id>` of the decision key that signed the authorization.

Each revoked lease and each advance of the feed head is recorded in the audit chain (`REVOKE` by `skgate-revocation-feed`, `REVOCATION_FEED`).

A refused page is never applied and is audited once per reason (`REVOCATION_FEED_REFUSED`). The reasons are:

* rollback (also a 409 from a restored gate);
* gap;
* fork;
* another key, another gate, or a non-production gate;
* stale;
* unreachable.

**Fail closed.** The revocation state is current for `--feed-max-age` (default 60 s, at most 1 h) after the last verified sync. A restarted
server is not current until its first sync. While the state is not current:

* `POST /v1/redeem` answers 503 `revocation_state_unknown` and consumes nothing;
* `POST /v1/leases` answers 503.

A gate restored from an older backup answers 409. skvault then keeps its state and stays fail-closed until an operator resets
`revocation-feed-state.json` deliberately.

Not covered: identifiers that skvault cannot map to a lease. These are `evidence:`, `evaluation:` and `approval:` identifiers, and `key:`
identifiers of keys other than the authorization signer. skgate already refuses `consume` for such decisions. A run that consumed before the
revocation is stopped by skrun's in-flight recheck, not by skvault.

## Rate limit and lockout

These are per process and in memory.

* **Redeem rate:** a token bucket per principal (`--redeem-rate`, default 5/s; `--redeem-burst`, default 20). Excess calls get 429 `rate_limited`.
* **Principal lockout:** `--lockout-failures` (default 5) failed redemptions within `--lockout-window` (default 5 min) lock the principal out
  for `--lockout-duration` (default 15 min). Failed redemptions are: an unknown token, a binding mismatch, an exhausted, expired or revoked
  lease, a malformed request, or a malformed digest. The lockout gets 429 `locked_out` with `Retry-After`, is audited (`LOCKOUT`), and is not
  lifted by a later success.
* **Lease revocation:** three binding failures on one lease (wrong digest, run or domain) revoke that lease.
* **Address lockout:** the same number of failed authentications from one address locks that address out of every endpoint.
