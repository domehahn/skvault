# Signed audit-head anchors (`application/vnd.skvault.audit-head.v1+json`)

skvault's audit log (`audit.jsonl`) is a SHA-256 hash chain. The chain detects any edit, insertion or re-ordering of a record. It cannot detect
two things on its own: truncation of the tail, and a consistent rewrite of the whole file. Anchors close that gap.

## What the server does

With `--anchor-file <sink>` the server signs its current audit head every `--anchor-interval` (default 1 min) when the head has moved, and once
on shutdown. Each anchor is one line of the sink: a DSSE envelope.

* Payload type: `application/vnd.skvault.audit-head.v1+json` (new; signer purpose `audit-anchor`). It must be added to the skillspec registry
  `docs/payload-types.md`; skvault is its only producer and `skvault audit verify --anchors` its verifier.
* Signature: Ed25519 over `PAE(payloadType, payload)`. The signature `keyid` and the payload `key_id` are `sha256:<hex of the public key>`.
* Key: an OpenBao Transit `ed25519` key (`--anchor-transit-key`). The private key never exists in skvault. The latest version is pinned at
  start, and every signature is verified locally before it is written. `--anchor-key-file` (a hex seed, mode 0600) exists for development only;
  `--production` refuses it.

Payload (`schema_version` `skvault.audit-head/v1`; unknown members are refused):

| member | meaning |
|---|---|
| `vault_id` | `--vault-id` (default `skvault/<environment>`) |
| `environment`, `production` | the environment the vault serves; `true` only with `--production` |
| `anchor_seq` | 1, 2, 3, ... with no gaps |
| `prev_anchor` | `sha256:<hex>` of the previous anchor's payload bytes (`""` for the first) |
| `audit_seq`, `audit_head` | the number of audit events and the hash of the last one (`genesis` for an empty log) |
| `issued_at` | RFC 3339 UTC |
| `key_id`, `key_custody` | the signing key and its custody (`openbao-transit` or `file`) |

The anchors chain to each other. An anchor therefore cannot be dropped from the sink, re-ordered or replaced without detection.

On start, an existing sink is verified against the anchor key and the audit log. A server whose audit log no longer contains an anchored head,
because it was truncated or rewritten while the server was down, refuses to start.

## What the operator does

The sink is evidence only if it leaves the host. Ship it after each interval to storage the vault host cannot rewrite, for example:

* WORM object storage;
* the ADP evidence store;
* a log pipeline.

Pin the anchor public key there, and periodically pin the anchor count. Then verify offline:

```bash
skvault audit verify --file audit.jsonl --anchors anchors.jsonl --anchor-key anchor.pub \
                     --vault-id skvault/prod --require-production [--min-anchors N]
```

The command exits non-zero when any of these holds:

* an anchor is not signed by a pinned key;
* an anchor is malformed or of another vault;
* the anchor chain is broken (dropped, re-ordered or replaced anchor);
* `audit_seq` or `issued_at` goes backwards;
* with `--require-production`: an anchor is not a production anchor signed through OpenBao Transit;
* the sink holds fewer anchors than `--min-anchors`;
* the audit log chain is broken;
* the audit log is shorter than an anchored `audit_seq` (**tail truncation**);
* the event at an anchored `audit_seq` has another hash (**rewrite**).

The log may have grown after the last anchor: that is not an error.

`anchor.pub` holds the hex public key, one per line (several during a key rotation), or `{"keys":[{"public_key_hex":"..."}]}`. Read the
public key of the Transit key with `GET /v1/transit/keys/<name>` (base64 → hex).

## Limits

* Events written after the last anchor and before a compromise can still be truncated. The anchor interval bounds that window.
* An attacker who controls the host can stop anchoring. Alert on a sink that stops growing while the service runs.
* The anchor key is a Transit key. Whoever holds a token with `transit/sign/<anchor key>` can sign anchors. Give skvault's token only that
  permission on that key.
