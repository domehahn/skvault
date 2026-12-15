package main

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/domehahn/skvault/pkg/api"
	"github.com/domehahn/skvault/pkg/audit"
	"github.com/domehahn/skvault/pkg/auth"
	"github.com/domehahn/skvault/pkg/client"
	"github.com/domehahn/skvault/pkg/crypto"
	"github.com/domehahn/skvault/pkg/gateauth"
	"github.com/domehahn/skvault/pkg/lease"
	"github.com/domehahn/skvault/pkg/secretstore"
)

const version = "0.2.0"

func main() { os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr)) }

func usage(w io.Writer) {
	fmt.Fprintln(w, `skvault - lease broker for skill runtime secrets (prototype; see README for maturity)

Server:
  skvault serve --dir <data dir> --environment <env> --principals <file> --gate-keys <file>
                (--master-key-file <file> | --passphrase-env <VAR>)
                [--listen 127.0.0.1:8443] [--tls-cert <pem> --tls-key <pem> [--client-ca <pem>]]
  skvault principal new --name <name> --role issuer|runner|revoker|auditor|admin   (prints a token once and its principals entry)
  skvault keygen master --out <file>                                               (random 32-byte master key, mode 0600)

Client (token is read from the environment variable named by --token-env, never from a flag):
  skvault lease create --server <url> --token-env <VAR> --authorization <file> --secret <name>
                       [--domain <d>] [--ttl-seconds <n>] [--uses <n>] [--ca <pem>]
  skvault lease revoke --server <url> --token-env <VAR> --id <lease id> [--reason <text>]
  skvault lease revoke-by --server <url> --token-env <VAR> [--artifact-digest d] [--authorization-id a] [--run-id r] [--reason t]
  skvault secret put --server <url> --token-env <VAR> --name <name>                (value from stdin)

Offline:
  skvault audit verify --file <audit.jsonl> [--head-seq N --head-hash H]           (exit 1 on any break; pin the head to detect truncation)
  skvault version`)
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		usage(stderr)
		return 1
	}
	var err error
	switch args[0] {
	case "version":
		fmt.Fprintf(stdout, "skvault version %s\n", version)
	case "serve":
		err = serve(args[1:], stderr)
	case "principal":
		err = principal(args[1:], stdout)
	case "keygen":
		err = keygen(args[1:], stdout)
	case "lease":
		err = leaseCmd(args[1:], stdout)
	case "secret":
		err = secretCmd(args[1:], stdin, stdout)
	case "audit":
		err = auditCmd(args[1:], stdout)
	case "encrypt":
		err = errors.New("`encrypt` was removed: it derived keys with a fixed salt and one SHA-256 round. Use `skvault secret put`")
	default:
		fmt.Fprintf(stderr, "unknown command: %s\n", args[0])
		usage(stderr)
		return 1
	}
	if err != nil {
		fmt.Fprintf(stderr, "skvault: %v\n", err)
		return 1
	}
	return 0
}

func fs(name string) *flag.FlagSet {
	f := flag.NewFlagSet(name, flag.ContinueOnError)
	f.SetOutput(io.Discard)
	return f
}

func isLoopbackAddr(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func readKeyFile(path string) ([]byte, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if fi.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("master key file %s must not be accessible to group or others (chmod 600)", path)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return crypto.ParseMasterKey(strings.TrimSpace(string(raw)))
}

func serve(args []string, stderr io.Writer) error {
	f := fs("serve")
	dir := f.String("dir", "", "data directory (leases, secrets, audit)")
	listen := f.String("listen", "127.0.0.1:8443", "listen address")
	envName := f.String("environment", "", "the one environment this vault serves")
	principals := f.String("principals", "", "principals file")
	gateKeys := f.String("gate-keys", "", "skgate decision public key (hex) or key set JSON")
	mkFile := f.String("master-key-file", "", "file with a 32-byte master key in hex")
	passEnv := f.String("passphrase-env", "", "environment variable holding a passphrase (Argon2id)")
	cert := f.String("tls-cert", "", "TLS certificate (PEM)")
	key := f.String("tls-key", "", "TLS key (PEM)")
	clientCA := f.String("client-ca", "", "CA (PEM) for client certificates; enables mandatory mTLS")
	if err := f.Parse(args); err != nil {
		return err
	}
	if *dir == "" || *envName == "" || *principals == "" || *gateKeys == "" {
		return errors.New("--dir, --environment, --principals and --gate-keys are required")
	}
	if (*mkFile == "") == (*passEnv == "") {
		return errors.New("give exactly one of --master-key-file and --passphrase-env")
	}
	tlsOn := *cert != "" || *key != ""
	if tlsOn && (*cert == "" || *key == "") {
		return errors.New("--tls-cert and --tls-key go together")
	}
	if *clientCA != "" && !tlsOn {
		return errors.New("--client-ca needs TLS")
	}
	if !tlsOn && !isLoopbackAddr(*listen) {
		return errors.New("refusing to serve secrets over plain http on a non-loopback address; configure --tls-cert/--tls-key")
	}
	if err := os.MkdirAll(*dir, 0o700); err != nil {
		return err
	}
	reg, err := auth.Load(*principals)
	if err != nil {
		return err
	}
	gate, err := gateauth.LoadKeySet(*gateKeys)
	if err != nil {
		return err
	}
	var master []byte
	pass := ""
	if *mkFile != "" {
		if master, err = readKeyFile(*mkFile); err != nil {
			return err
		}
	} else if pass = os.Getenv(*passEnv); pass == "" {
		return fmt.Errorf("environment variable %s is empty", *passEnv)
	}
	secrets, err := secretstore.Open(filepath.Join(*dir, "secrets.json"), master, pass)
	if err != nil {
		return err
	}
	leases, err := lease.Open(filepath.Join(*dir, "leases.json"))
	if err != nil {
		return err
	}
	defer leases.Close()
	auditPath := filepath.Join(*dir, "audit.jsonl")
	al, err := audit.Open(auditPath)
	if err != nil {
		return err
	}
	h, err := api.New(api.Config{Leases: leases, Secrets: secrets, Audit: al, AuditPath: auditPath, Gate: gate, Principals: reg, Environment: *envName})
	if err != nil {
		return err
	}
	srv := &http.Server{Addr: *listen, Handler: h, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: 30 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 16 << 10}
	if tlsOn {
		cfg := &tls.Config{MinVersion: tls.VersionTLS12}
		if *clientCA != "" {
			pem, err := os.ReadFile(*clientCA)
			if err != nil {
				return err
			}
			pool := x509.NewCertPool()
			if !pool.AppendCertsFromPEM(pem) {
				return errors.New("no certificates in --client-ca")
			}
			cfg.ClientCAs, cfg.ClientAuth = pool, tls.RequireAndVerifyClientCert
		}
		srv.TLSConfig = cfg
	}
	n, head := al.Head()
	fmt.Fprintf(stderr, "skvault %s serving environment %q on %s (tls=%v mtls=%v) audit head seq=%d hash=%s\n", version, *envName, *listen, tlsOn, *clientCA != "", n, head)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	errc := make(chan error, 1)
	go func() {
		if tlsOn {
			errc <- srv.ListenAndServeTLS(*cert, *key)
		} else {
			errc <- srv.ListenAndServe()
		}
	}()
	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
		sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		return srv.Shutdown(sctx)
	}
}

func principal(args []string, stdout io.Writer) error {
	if len(args) == 0 || args[0] != "new" {
		return errors.New("usage: skvault principal new --name <name> --role <role>")
	}
	f := fs("principal new")
	name := f.String("name", "", "principal name")
	role := f.String("role", "", "issuer|runner|revoker|auditor|admin")
	if err := f.Parse(args[1:]); err != nil {
		return err
	}
	tok, p, err := auth.NewToken(*name, auth.Role(*role))
	if err != nil {
		return err
	}
	out, _ := json.MarshalIndent(map[string]any{"token": tok, "principal": p, "note": "the token is shown once; add only the principal entry to the principals file (mode 0600)"}, "", "  ")
	fmt.Fprintln(stdout, string(out))
	return nil
}

func keygen(args []string, stdout io.Writer) error {
	if len(args) == 0 || args[0] != "master" {
		return errors.New("usage: skvault keygen master --out <file>")
	}
	f := fs("keygen master")
	out := f.String("out", "", "output file")
	if err := f.Parse(args[1:]); err != nil {
		return err
	}
	if *out == "" {
		return errors.New("--out is required")
	}
	raw := make([]byte, crypto.KeySize)
	if _, err := rand.Read(raw); err != nil {
		return err
	}
	key := hex.EncodeToString(raw) + "\n"
	fh, err := os.OpenFile(*out, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err := fh.WriteString(key); err != nil {
		_ = fh.Close()
		return err
	}
	fmt.Fprintf(stdout, "master key written to %s (mode 0600); back it up in a separate secure location, the secrets are unrecoverable without it\n", *out)
	return fh.Close()
}

type connFlags struct{ server, tokenEnv, ca, cert, key *string }

func addConn(f *flag.FlagSet) connFlags {
	return connFlags{f.String("server", "", "skvault base URL"), f.String("token-env", "", "env var with the principal token"),
		f.String("ca", "", "CA to trust (PEM)"), f.String("client-cert", "", "client certificate (PEM)"), f.String("client-key", "", "client key (PEM)")}
}

func (c connFlags) client() (*client.Client, error) {
	if *c.server == "" || *c.tokenEnv == "" {
		return nil, errors.New("--server and --token-env are required")
	}
	tok := os.Getenv(*c.tokenEnv)
	if tok == "" {
		return nil, fmt.Errorf("environment variable %s is empty", *c.tokenEnv)
	}
	hc, err := client.HTTPClient(*c.ca, *c.cert, *c.key)
	if err != nil {
		return nil, err
	}
	return &client.Client{BaseURL: *c.server, Token: tok, HTTP: hc}, nil
}

func leaseCmd(args []string, stdout io.Writer) error {
	if len(args) == 0 {
		return errors.New("usage: skvault lease create|revoke|revoke-by")
	}
	f := fs("lease " + args[0])
	conn := addConn(f)
	ctx := context.Background()
	switch args[0] {
	case "create":
		authz := f.String("authorization", "", "file with the skgate signed_authorization DSSE envelope")
		secret := f.String("secret", "", "secret name")
		domain := f.String("domain", "", "allowed egress domain")
		ttl := f.Int("ttl-seconds", 0, "lease ttl in seconds (default 300)")
		uses := f.Int("uses", 0, "max uses (default 1)")
		if err := f.Parse(args[1:]); err != nil {
			return err
		}
		c, err := conn.client()
		if err != nil {
			return err
		}
		raw, err := os.ReadFile(*authz)
		if err != nil {
			return err
		}
		var probe struct {
			Signed json.RawMessage `json:"signed_authorization"`
		}
		if json.Unmarshal(raw, &probe) == nil && len(probe.Signed) > 0 { // accept skgate's whole issuance response too
			raw = probe.Signed
		}
		l, tok, err := c.CreateLease(ctx, client.IssueRequest{SignedAuthorization: raw, SecretName: *secret, AllowedDomain: *domain, TTLSeconds: *ttl, MaxUses: *uses})
		if err != nil {
			return err
		}
		out, _ := json.MarshalIndent(map[string]any{"lease": l, "token": tok, "note": "the token is shown once"}, "", "  ")
		fmt.Fprintln(stdout, string(out))
	case "revoke":
		id := f.String("id", "", "lease id")
		reason := f.String("reason", "", "reason")
		if err := f.Parse(args[1:]); err != nil {
			return err
		}
		c, err := conn.client()
		if err != nil {
			return err
		}
		if err := c.Revoke(ctx, *id, *reason); err != nil {
			return err
		}
		fmt.Fprintln(stdout, "revoked")
	case "revoke-by":
		ad := f.String("artifact-digest", "", "")
		ai := f.String("authorization-id", "", "")
		rid := f.String("run-id", "", "")
		reason := f.String("reason", "", "reason")
		if err := f.Parse(args[1:]); err != nil {
			return err
		}
		c, err := conn.client()
		if err != nil {
			return err
		}
		n, err := c.RevokeBy(ctx, *ad, *ai, *rid, *reason)
		if err != nil {
			return err
		}
		fmt.Fprintf(stdout, "revoked %d lease(s)\n", n)
	default:
		return fmt.Errorf("unknown lease command %q (the old in-process `lease create --skill` is gone: it produced tokens no process could validate)", args[0])
	}
	return nil
}

func secretCmd(args []string, stdin io.Reader, stdout io.Writer) error {
	if len(args) == 0 || args[0] != "put" {
		return errors.New("usage: skvault secret put --server <url> --token-env <VAR> --name <name>  (value on stdin)")
	}
	f := fs("secret put")
	conn := addConn(f)
	name := f.String("name", "", "secret name")
	if err := f.Parse(args[1:]); err != nil {
		return err
	}
	c, err := conn.client()
	if err != nil {
		return err
	}
	val, err := io.ReadAll(io.LimitReader(stdin, 64<<10+1))
	if err != nil {
		return err
	}
	val = []byte(strings.TrimRight(string(val), "\r\n"))
	if err := c.PutSecret(context.Background(), *name, val); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "stored %s\n", *name)
	return nil
}

func auditCmd(args []string, stdout io.Writer) error {
	if len(args) == 0 || args[0] != "verify" {
		return errors.New("usage: skvault audit verify --file <audit.jsonl> [--head-seq N --head-hash H]")
	}
	f := fs("audit verify")
	file := f.String("file", "", "audit file")
	seq := f.String("head-seq", "", "pinned head sequence")
	hash := f.String("head-hash", "", "pinned head hash")
	if err := f.Parse(args[1:]); err != nil {
		return err
	}
	if (*seq == "") != (*hash == "") {
		return errors.New("--head-seq and --head-hash go together")
	}
	if *seq != "" {
		n, err := strconv.ParseUint(*seq, 10, 64)
		if err != nil {
			return errors.New("--head-seq must be a number")
		}
		if err := audit.VerifyHead(*file, n, *hash); err != nil {
			return err
		}
		fmt.Fprintf(stdout, "ok: chain intact and ends at the pinned head (seq %d)\n", n)
		return nil
	}
	n, head, err := audit.Verify(*file)
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "ok: %d events, head %s\n", n, head)
	return nil
}
