# Security Policy

## Reporting Security Issues
Please report credential management or crypto vulnerabilities immediately via GitHub Security Advisories.

## Threat Model & Security Posture
- Master passphrase encryption using authenticated AES-256-GCM
- Ephemeral lease tokens must never leak raw master secrets to AI prompt contexts
- Strict domain egress allowlist enforcement and expiration TTL guarantees
- Tamper-evident cryptographic audit logs
