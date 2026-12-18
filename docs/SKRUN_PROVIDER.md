# skrun secret provider contract (M-V3, WP7)

skrun's `internal/secret.Provider` is

```go
type Provider interface {
    GetSecret(ctx context.Context, name string) (string, error)
}
```

`github.com/domehahn/skvault/pkg/client.Provider` implements exactly this method set and imports only the standard library, so skrun can use it as a drop-in. **This repository does not change skrun.** The integration PR in skrun is: add the dependency, construct a `client.Provider` when `--vault-url` is given, and refuse the environment provider for that run.

## Flow

1. The orchestrator obtains a skgate execution authorization for the run (`allowed_secrets` in `runtime_policy` names the secrets the run may use).
2. For each allowed secret the orchestrator (principal role `issuer`) calls `Client.CreateLease` with the signed authorization. It receives one single-use token per secret.
3. The orchestrator gives skrun the tokens through a channel that is not the sandbox environment (a 0600 file or a pipe, never `SKRUN_SECRET_*` env). skrun holds them in memory.
4. skrun verifies the authorization and consumes it at skgate as today, computes the tree digest of the artifact it is about to run (`DigestDirectory`) and builds
   `client.Provider{Client: runnerClient, SkillDigest: <that digest>, RunID: authz.RunID, Domain: <egress domain or "">, Leases: tokens}`.
5. skrun calls `GetSecret(ctx, name)` at the start of the run, injects the value into the sandbox through its existing secret path, and never writes it to the receipt, stdout capture or logs.

## Rules for the implementer

- Use the digest skrun **computed**, not the one in the authorization: a mismatch is the point of the check.
- A secret without a lease is an error. There is no fallback to environment variables.
- Any error (HTTP 403 denial, 503, network) aborts the run before the skill starts; do not retry a 403 (`uses_exhausted`, `revoked`, `digest_mismatch` will not change). A 503 means no use was consumed and may be retried.
- The runner token must have role `runner` and nothing else; the orchestrator holds `issuer`. Do not give one principal both.
- Keep `value_b64` out of any log, receipt or error. `client.Error` carries only the server's short message and reason code.
- Use `client.HTTPClient(caFile, certFile, keyFile)`: TLS 1.2+, pinned CA, optional client certificate, no redirects. Plain http is only allowed for loopback.

## Test the integration must contain

A secret never appears in the receipt, the stdout/stderr capture, the sandbox process environment or `/proc` of the sandbox (plan test N23); a lease reused beyond `max_uses`, for another digest, another domain, after revoke or expiry is refused by skvault. A lease whose artifact skgate revokes or quarantines during the run is refused at redeem (`revoked`), and a skvault without a current skgate revocation state refuses with a retryable 503.

## Compatibility with skrun's `internal/secret/skvault.go` (WP7)

skrun ships its own client, `SkvaultProvider`. It is wire-compatible with `pkg/client.Provider` and imports nothing from skvault. The WP7 changes
keep that client working:

| skrun does | skvault after WP7 |
|---|---|
| `POST /v1/redeem` `{"token","skill_digest","run_id","domain"}` | unchanged request and success answer (`value_b64`, `lease_id`, `secret_name`, `remaining_uses`) |
| sends the digest it **computed** (`DigestDirectory`, skillspec tree digest v1: `sha256:<64 lowercase hex>`) | only that exact format is accepted. Any other spelling, such as upper case, is refused before lookup (403 `digest_mismatch`). skrun's digest is already lowercase |
| sends `Authorization: Bearer <runner token>`; `skrun exec` refuses to start without a token (`--vault-token-file` or `SKRUN_SKVAULT_TOKEN`) | accepted. In production, configure the runner principal with **both** `cert_identity` and `token_sha256`, so the token is a second factor bound to the certificate. A bare `Bearer` header (empty token) is treated as "no token", should skrun ever allow certificate-only runners |
| presents a client certificate (`--vault-ca-file`, `--vault-cert-file`, `--vault-key-file` → `SkvaultHTTPClient`) | **required in production**. The certificate must match the runner principal's `cert_identity`. A token of another principal with that certificate, or a token alone, is refused with 401 |
| `SkvaultError.Retryable()` is true only for 503 | correct for the new 503 `revocation_state_unknown`: no use was consumed, and a retry after skgate's feed recovers succeeds. Its `Reason` names the cause |
| aborts on 403 (no retry) | correct for 403 `revoked`, which now also follows a skgate revocation or quarantine arriving through the feed, even mid-lease |
| treats other non-200 answers as errors | 429 `rate_limited` and 429 `locked_out` abort the run. A correct runner never reaches them (one redeem per secret per run) |

What the skrun side has to configure for a production skvault: `--vault-ca-file`, `--vault-cert-file` and `--vault-key-file` for the runner
identity, in addition to the runner token it already requires. skrun needs no code change.

The orchestrator (`issuer`) needs the same: a certificate whose `cert_identity` is configured. Lease issuance answers 503 while the revocation
state is unknown, and 403 for a revoked or quarantined artifact.

Not changed by WP7: the lease token format (`skv_` + 64 hex), the lease file handover (`LoadLeases`), the `allowed_secrets` binding, and the
one lease per `(authorization, secret)` rule.
