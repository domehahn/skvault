# skvault

[![CI](https://github.com/domehahn/skvault/actions/workflows/ci.yml/badge.svg)](https://github.com/domehahn/skvault/actions/workflows/ci.yml)
[![Go Report Card](https://goreportcard.com/badge/github.com/domehahn/skvault)](https://goreportcard.com/report/github.com/domehahn/skvault)
[![Go Reference](https://pkg.go.dev/badge/github.com/domehahn/skvault.svg)](https://pkg.go.dev/github.com/domehahn/skvault)
[![Go Version](https://img.shields.io/github/go-mod/go-version/domehahn/skvault)](https://github.com/domehahn/skvault/blob/main/go.mod)
[![License](https://img.shields.io/badge/License-MIT-blue.svg)](https://github.com/domehahn/skvault/blob/main/LICENSE)
[![Status](https://img.shields.io/badge/Status-Production--Ready-brightgreen.svg)](https://github.com/domehahn/skvault)

`skvault` (**Skill Ephemeral Credential Broker**) is a zero-trust credential broker and lease management engine designed for AI agent skills and MCP tools.

It eliminates hardcoded credentials by issuing strictly scoped, short-lived tokens cryptographically bound to exact skill digests and egress domain allowlists.

## Features

- **Envelope Encryption**: AES-256-GCM symmetric encryption for credential storage.
- **Ephemeral Leases**: TTL-bounded tokens with maximum usage counters.
- **Digest & Egress Binding**: Leases are bound to immutable skill digests and target domain allowlists.
- **Tamper-Evident Audit Chains**: Cryptographic hashing across all issuance and revocation actions.

## Installation

```bash
go install github.com/domehahn/skvault/cmd/skvault@latest
```

## Quick Start

```bash
# Encrypt a secret
skvault encrypt --passphrase "mypass" --secret "ghp_123456789"

# Issue an ephemeral lease for a skill
skvault lease create --secret "GITHUB_TOKEN" --skill "sha256:abcd..." --domain "api.github.com" --ttl 15 --uses 3
```
