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
- Listener: bearer tokens always; plain http only on loopback; `--client-ca` makes mTLS mandatory in addition to the token.

## What it does not protect against
- A compromised vault process or host: the master key and decrypted secrets live in process memory. There is no HSM, KMS or OpenBao backend yet.
- Rewriting of the audit file together with its chain, or tail truncation, unless the head is pinned outside the host (`skvault audit verify --head-seq --head-hash`).
- A malicious skill that is given a secret: skvault limits who may get a value and when; it does not control what the runtime does with it afterwards (that is skrun's sandbox and egress policy).
- Revocation that nothing tells skvault about: there is no skgate status polling; leases are revoked only through its API.
- Denial of service, brute force against principal tokens (tokens are 256-bit random, but there is no rate limiting or lockout), multi-node operation.
- Signing-key custody for the supply chain (not implemented; see the lifecycle plan M-V4).
