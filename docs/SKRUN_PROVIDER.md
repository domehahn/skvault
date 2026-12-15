# skrun secret provider contract (M-V3)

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

A secret never appears in the receipt, the stdout/stderr capture, the sandbox process environment or `/proc` of the sandbox (plan test N23); a lease reused beyond `max_uses`, for another digest, another domain, after revoke or expiry is refused by skvault.
