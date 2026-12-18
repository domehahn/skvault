// Package client is the Go client of skvault for orchestrators (CreateLease) and for skrun (Provider).
//
// Provider has exactly the method set of skrun's internal/secret.Provider
//
//	GetSecret(ctx context.Context, name string) (string, error)
//
// so skrun can import this package and use *Provider where it uses secret.Provider, without any change to skvault. See
// docs/SKRUN_PROVIDER.md for the contract. This package imports only the standard library.
package client

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"time"
)

// Client talks to one skvault server with one principal token.
type Client struct {
	BaseURL string
	Token   string
	HTTP    *http.Client
}

// HTTPClient builds an http.Client for the server. caFile pins the server CA (PEM); certFile/keyFile present a client certificate
// when the server runs with mTLS. Redirects are never followed (a redirect could carry the bearer token elsewhere).
func HTTPClient(caFile, certFile, keyFile string) (*http.Client, error) {
	cfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if caFile != "" {
		pem, err := os.ReadFile(caFile)
		if err != nil {
			return nil, err
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, errors.New("no certificates in CA file")
		}
		cfg.RootCAs = pool
	}
	if certFile != "" || keyFile != "" {
		c, err := tls.LoadX509KeyPair(certFile, keyFile)
		if err != nil {
			return nil, err
		}
		cfg.Certificates = []tls.Certificate{c}
	}
	return &http.Client{
		Timeout:       15 * time.Second,
		Transport:     &http.Transport{TLSClientConfig: cfg},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}, nil
}

// Error is a non-2xx answer. Body text is the server's short error, never a secret.
type Error struct {
	Status int
	Msg    string
	Reason string
}

func (e *Error) Error() string {
	if e.Reason != "" {
		return fmt.Sprintf("skvault: HTTP %d: %s (%s)", e.Status, e.Msg, e.Reason)
	}
	return fmt.Sprintf("skvault: HTTP %d: %s", e.Status, e.Msg)
}

func (c *Client) do(ctx context.Context, method, path string, in, out any) error {
	u, err := url.Parse(c.BaseURL)
	if err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") {
		return errors.New("skvault: invalid base URL")
	}
	if u.Scheme == "http" && !isLoopback(u.Hostname()) {
		return errors.New("skvault: refusing to send a bearer token over plain http to a non-loopback host")
	}
	var body io.Reader
	if in != nil {
		raw, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, u.JoinPath(path).String(), body)
	if err != nil {
		return err
	}
	if c.Token != "" { // a certificate-only principal (mTLS) sends no bearer token
		req.Header.Set("Authorization", "Bearer "+c.Token)
	}
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	hc := c.HTTP
	if hc == nil {
		hc, _ = HTTPClient("", "", "")
	}
	resp, err := hc.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			return fmt.Errorf("skvault: request failed: %w", ue.Err)
		}
		return err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		var e struct{ Error, Reason string }
		_ = json.Unmarshal(raw, &e)
		return &Error{Status: resp.StatusCode, Msg: e.Error, Reason: e.Reason}
	}
	if out != nil {
		return json.Unmarshal(raw, out)
	}
	return nil
}

func isLoopback(h string) bool {
	if h == "localhost" {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

// Lease is the public view of a lease (never contains the token hash).
type Lease struct {
	LeaseID         string    `json:"lease_id"`
	SecretName      string    `json:"secret_name"`
	SkillDigest     string    `json:"skill_digest"`
	AllowedDomain   string    `json:"allowed_domain,omitempty"`
	AuthorizationID string    `json:"authorization_id"`
	RunID           string    `json:"run_id"`
	ExpiresAt       time.Time `json:"expires_at"`
	MaxUses         int       `json:"max_uses"`
	UseCount        int       `json:"use_count"`
	Revoked         bool      `json:"revoked"`
}

// IssueRequest asks for a lease. SignedAuthorization is the DSSE envelope skgate returned as signed_authorization.
type IssueRequest struct {
	SignedAuthorization json.RawMessage `json:"signed_authorization"`
	SecretName          string          `json:"secret_name"`
	AllowedDomain       string          `json:"allowed_domain,omitempty"`
	TTLSeconds          int             `json:"ttl_seconds,omitempty"`
	MaxUses             int             `json:"max_uses,omitempty"`
}

// CreateLease (role issuer) returns the lease and its bearer token; the token is shown only here.
func (c *Client) CreateLease(ctx context.Context, r IssueRequest) (Lease, string, error) {
	var out struct {
		Lease Lease  `json:"lease"`
		Token string `json:"token"`
	}
	if err := c.do(ctx, http.MethodPost, "/v1/leases", r, &out); err != nil {
		return Lease{}, "", err
	}
	return out.Lease, out.Token, nil
}

// Redeem (role runner) exchanges a lease token for the secret value, consuming one use.
func (c *Client) Redeem(ctx context.Context, token, skillDigest, runID, domain string) ([]byte, error) {
	var out struct {
		ValueB64 string `json:"value_b64"`
	}
	err := c.do(ctx, http.MethodPost, "/v1/redeem", map[string]string{"token": token, "skill_digest": skillDigest, "run_id": runID, "domain": domain}, &out)
	if err != nil {
		return nil, err
	}
	return base64.StdEncoding.Strict().DecodeString(out.ValueB64)
}

// Revoke (role revoker or admin) revokes one lease.
func (c *Client) Revoke(ctx context.Context, leaseID, reason string) error {
	return c.do(ctx, http.MethodPost, "/v1/leases/"+url.PathEscape(leaseID)+"/revoke", map[string]string{"reason": reason}, nil)
}

// RevokeBy revokes every lease for an artifact digest / authorization / run; returns how many were revoked.
func (c *Client) RevokeBy(ctx context.Context, artifactDigest, authorizationID, runID, reason string) (int, error) {
	var out struct {
		Revoked int `json:"revoked"`
	}
	err := c.do(ctx, http.MethodPost, "/v1/revocations", map[string]string{"artifact_digest": artifactDigest, "authorization_id": authorizationID, "run_id": runID, "reason": reason}, &out)
	return out.Revoked, err
}

// PutSecret (role admin) stores a secret value.
func (c *Client) PutSecret(ctx context.Context, name string, value []byte) error {
	return c.do(ctx, http.MethodPut, "/v1/secrets/"+url.PathEscape(name), map[string]string{"value_b64": base64.StdEncoding.EncodeToString(value)}, nil)
}

// Provider is the skrun secret provider: one run, one skill digest, one lease token per secret name. It never reads the process
// environment. Construct it with the leases the orchestrator created for this run.
type Provider struct {
	Client      *Client
	SkillDigest string            // tree digest skrun computed for the artifact it executes
	RunID       string            // run id from the execution authorization
	Domain      string            // egress domain of the run, when the leases are domain-bound
	Leases      map[string]string // secret name -> lease token
}

// GetSecret redeems the lease for name. A secret without a lease, or any denial, is an error: there is no fallback.
func (p *Provider) GetSecret(ctx context.Context, name string) (string, error) {
	tok, ok := p.Leases[name]
	if !ok || tok == "" {
		return "", fmt.Errorf("skvault: no lease for secret %q", name)
	}
	v, err := p.Client.Redeem(ctx, tok, p.SkillDigest, p.RunID, p.Domain)
	if err != nil {
		return "", fmt.Errorf("skvault: secret %q: %w", name, err)
	}
	return string(v), nil
}
