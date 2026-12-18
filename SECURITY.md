# Security Policy

## Reporting Security Issues
Please report credential management or crypto vulnerabilities immediately via GitHub Security Advisories.

## Status
Prototype. Do not use it for production secrets before an independent review (see README, Maturity).

## What the code enforces (each item is covered by a test and a mutation check)
- A lease is only issued from a **verified skgate execution authorization** (Ed25519 DSSE, pinned key set, audience, expiry, lifetime, environment, `runtime_policy.allowed_secrets`).
- A lease is bound to the tree digest, the run id, the authorization id and optionally one egress domain. Every binding must be presented at redemption; an omitted value is a denial, not a wildcard. A lease never outlives its authorization. One lease per `(authorization, secret)`.
- Tokens: 256-bit random, stored only as SHA-256. Use counting is atomic and persisted before a secret is returned.
- Roles are separated: the principal that issues leases cannot redeem; the one that redeems cannot issue; an admin cannot redeem and so cannot read a secret back through the API.
- Secrets at rest: AES-256-GCM, per-secret random salt, HKDF-SHA256 from a master key, secret name as AAD; the master key comes from a 0600 key file or from Argon2id over a passphrase (12+ characters) with a random salt in the store header.
- Audit: persisted SHA-256 hash chain; the server refuses to start on a broken chain; an operation whose audit record cannot be written fails closed (no secret delivered, a just-issued lease is revoked, the use is refunded). Audit events never contain secret values or tokens.
- Listener: plain http only on loopback; `--client-ca` makes mTLS mandatory. A principal is identified by its verified client certificate (`cert_identity`), its bearer token, or both. A certificate and a token of different principals are refused, and a certificate-bound principal never authenticates by token alone. `--production` refuses bearer-only principals.
- Revocation: the signed skgate revocation feed is verified (pinned decision key, gate, production, nonce, freshness, hash chain; rollback, gap and fork refused) and revokes leases of revoked or quarantined artifacts. Redeem and issue fail closed (503) when no feed sync was verified within `--feed-max-age`.
- Production key custody: secrets in OpenBao KV v2 with per-secret data keys wrapped by OpenBao Transit; audit-head anchors signed by a Transit key; `--production` refuses in-memory master keys and file anchor keys.
- Audit anchors: signed, chained audit heads in an operator-pinned sink; offline verification detects tail truncation and consistent rewrites.
- Rate limit and lockout on redeem and authentication failures; repeated binding failures revoke the lease.

## What it does not protect against
- A compromised vault process or host: decrypted secrets (and, outside production, the master key) live in process memory, and the OpenBao token can unwrap data keys while it is valid.
- Truncation of audit events written after the last anchor, or of the anchor sink itself, unless the sink is shipped off the host and its anchor count pinned.
- A malicious skill that is given a secret: skvault limits who may get a value and when; it does not control what the runtime does with it afterwards (that is skrun's sandbox and egress policy).
- Revocations skvault cannot map to a lease (`evidence:`, `evaluation:`, `approval:` identifiers): skgate refuses consume for those decisions, and skrun's in-flight recheck stops a running job.
- Denial of service, distributed brute force (the limiter is per process and in memory), multi-node operation.
- Signing-key custody for the supply chain (not implemented; see the lifecycle plan M-V4).
