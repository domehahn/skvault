package main

import (
	"context"
	"crypto/ed25519"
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
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/domehahn/skgate/pkg/revfeed"

	"github.com/domehahn/skvault/pkg/anchor"
	"github.com/domehahn/skvault/pkg/api"
	"github.com/domehahn/skvault/pkg/audit"
	"github.com/domehahn/skvault/pkg/auth"
	"github.com/domehahn/skvault/pkg/client"
	"github.com/domehahn/skvault/pkg/crypto"
	"github.com/domehahn/skvault/pkg/gateauth"
	"github.com/domehahn/skvault/pkg/lease"
	"github.com/domehahn/skvault/pkg/openbao"
	"github.com/domehahn/skvault/pkg/ratelimit"
	"github.com/domehahn/skvault/pkg/revocation"
	"github.com/domehahn/skvault/pkg/secretstore"
)

const version = "0.3.0"

func main() { os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr)) }

func usage(w io.Writer) {
	fmt.Fprintln(w, `skvault - lease broker for skill runtime secrets (prototype; see README for maturity)

Server:
  skvault serve --dir <data dir> --environment <env> --principals <file> --gate-keys <file>
                (--master-key-file <file> | --passphrase-env <VAR> | --transit-key <name>)
                [--listen 127.0.0.1:8443] [--tls-cert <pem> --tls-key <pem> [--client-ca <pem>]]
                [--openbao-addr <url> --openbao-token-file <file> [--openbao-ca <pem>] [--transit-mount transit]]
                [--secret-backend file|openbao-kv [--kv-mount secret] [--kv-prefix skvault/<env>]]
                [--feed-url <skgate url> --feed-gate-id <id> [--feed-key-id <key id>] [--feed-token-file <file>] [--feed-max-age 60s]]
                [--anchor-file <sink> (--anchor-transit-key <name> | --anchor-key-file <file>) [--anchor-interval 1m]]
                [--redeem-rate 5 --redeem-burst 20 --lockout-failures 5 --lockout-window 5m --lockout-duration 15m]
                [--production]   (refuses every development configuration; see docs/PRODUCTION.md)
  skvault principal new --name <name> --role issuer|runner|revoker|auditor|admin   (prints a token once and its principals entry)
  skvault keygen master --out <file>                                               (random 32-byte master key, mode 0600)
  skvault keygen anchor --out <file>                                               (development anchor key; prints the public key)

Client (token is read from the environment variable named by --token-env, never from a flag):
  skvault lease create --server <url> --token-env <VAR> --authorization <file> --secret <name>
                       [--domain <d>] [--ttl-seconds <n>] [--uses <n>] [--ca <pem>]
  skvault lease revoke --server <url> --token-env <VAR> --id <lease id> [--reason <text>]
  skvault lease revoke-by --server <url> --token-env <VAR> [--artifact-digest d] [--authorization-id a] [--run-id r] [--reason t]
  skvault secret put --server <url> --token-env <VAR> --name <name>                (value from stdin)

Offline:
  skvault audit verify --file <audit.jsonl> [--head-seq N --head-hash H]           (exit 1 on any break; pin the head to detect truncation)
  skvault audit verify --file <audit.jsonl> --anchors <sink> --anchor-key <pub>    (every signed anchored head must still be in the log)
                       [--vault-id V] [--min-anchors N] [--require-production]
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

func readSecretFile(path, what string) (string, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return "", err
	}
	if fi.Mode().Perm()&0o077 != 0 {
		return "", fmt.Errorf("%s file %s must not be accessible to group or others (chmod 600)", what, path)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	v := strings.TrimSpace(string(raw))
	if v == "" {
		return "", fmt.Errorf("%s file %s is empty", what, path)
	}
	return v, nil
}

type serveFlags struct {
	dir, listen, envName, principals, gateKeys, mkFile, passEnv, cert, key, clientCA *string
	production                                                                       *bool
	vaultID                                                                          *string
	// OpenBao
	obAddr, obTokenFile, obCA, backend, kvMount, kvPrefix, transitMount, transitKey *string
	// revocation feed
	feedURL, feedGateID, feedKeyID, feedTokenFile, feedCA, feedCert, feedKey *string
	feedInterval, feedMaxAge                                                 *time.Duration
	// audit-head anchors
	anchorFile, anchorKeyFile, anchorTransitKey *string
	anchorInterval                              *time.Duration
	// redeem rate limit and lockout
	redeemRate                     *float64
	redeemBurst, lockoutFailures   *int
	lockoutWindow, lockoutDuration *time.Duration
}

func serveFlagSet() (*flag.FlagSet, *serveFlags) {
	f := fs("serve")
	v := &serveFlags{
		dir:        f.String("dir", "", "data directory (leases, secrets, audit)"),
		listen:     f.String("listen", "127.0.0.1:8443", "listen address"),
		envName:    f.String("environment", "", "the one environment this vault serves"),
		principals: f.String("principals", "", "principals file"),
		gateKeys:   f.String("gate-keys", "", "skgate decision public key (hex) or key set JSON"),
		mkFile:     f.String("master-key-file", "", "file with a 32-byte master key in hex (development; refused in production)"),
		passEnv:    f.String("passphrase-env", "", "environment variable holding a passphrase (Argon2id; development; refused in production)"),
		cert:       f.String("tls-cert", "", "TLS certificate (PEM)"),
		key:        f.String("tls-key", "", "TLS key (PEM)"),
		clientCA:   f.String("client-ca", "", "CA (PEM) for client certificates; enables mandatory mTLS"),
		production: f.Bool("production", false, "production mode: refuse every development configuration (see docs/PRODUCTION.md)"),
		vaultID:    f.String("vault-id", "", "identity of this vault in its audit anchors (default skvault/<environment>)"),

		obAddr:       f.String("openbao-addr", "", "OpenBao address (https; plain http only to loopback)"),
		obTokenFile:  f.String("openbao-token-file", "", "file (mode 0600) with the OpenBao token (or SKVAULT_OPENBAO_TOKEN)"),
		obCA:         f.String("openbao-ca", "", "CA (PEM) for the OpenBao server"),
		backend:      f.String("secret-backend", "file", "file | openbao-kv"),
		kvMount:      f.String("kv-mount", "secret", "OpenBao KV v2 mount"),
		kvPrefix:     f.String("kv-prefix", "", "path prefix inside the KV mount (default skvault/<environment>)"),
		transitMount: f.String("transit-mount", "transit", "OpenBao Transit mount"),
		transitKey:   f.String("transit-key", "", "Transit encryption key that wraps the per-secret data keys (envelope encryption)"),

		feedURL:       f.String("feed-url", "", "skgate base URL of the signed revocation feed"),
		feedGateID:    f.String("feed-gate-id", "", "gate id the feed must carry"),
		feedKeyID:     f.String("feed-key-id", "", "key id (in --gate-keys) of the decision key that signs the feed (default: the only valid key)"),
		feedTokenFile: f.String("feed-token-file", "", "file (mode 0600) with the skgate bearer token for the feed"),
		feedCA:        f.String("feed-ca", "", "CA (PEM) for skgate"),
		feedCert:      f.String("feed-client-cert", "", "client certificate (PEM) for skgate"),
		feedKey:       f.String("feed-client-key", "", "client key (PEM) for skgate"),
		feedInterval:  f.Duration("feed-interval", 15*time.Second, "revocation feed poll interval"),
		feedMaxAge:    f.Duration("feed-max-age", 60*time.Second, "longest time after a verified sync during which the revocation state counts as current"),

		anchorFile:       f.String("anchor-file", "", "sink file for signed audit-head anchors (ship it off the host and pin it)"),
		anchorKeyFile:    f.String("anchor-key-file", "", "file (mode 0600) with an Ed25519 seed in hex for anchors (development; refused in production)"),
		anchorTransitKey: f.String("anchor-transit-key", "", "OpenBao Transit ed25519 key that signs anchors"),
		anchorInterval:   f.Duration("anchor-interval", time.Minute, "audit-head anchor interval"),

		redeemRate:      f.Float64("redeem-rate", 5, "redeem calls per second per principal"),
		redeemBurst:     f.Int("redeem-burst", 20, "redeem burst per principal"),
		lockoutFailures: f.Int("lockout-failures", 5, "failed redemptions (or authentications) within --lockout-window that lock the caller out"),
		lockoutWindow:   f.Duration("lockout-window", 5*time.Minute, "failure counting window"),
		lockoutDuration: f.Duration("lockout-duration", 15*time.Minute, "lockout duration"),
	}
	return f, v
}

// validateServe checks the flag combination; production refuses every development configuration before anything is read.
func validateServe(v *serveFlags) error {
	if *v.dir == "" || *v.envName == "" || *v.principals == "" || *v.gateKeys == "" {
		return errors.New("--dir, --environment, --principals and --gate-keys are required")
	}
	keyModes := 0
	for _, s := range []string{*v.mkFile, *v.passEnv, *v.transitKey} {
		if s != "" {
			keyModes++
		}
	}
	if keyModes != 1 {
		return errors.New("give exactly one of --master-key-file, --passphrase-env and --transit-key")
	}
	tlsOn := *v.cert != "" || *v.key != ""
	if tlsOn && (*v.cert == "" || *v.key == "") {
		return errors.New("--tls-cert and --tls-key go together")
	}
	if *v.clientCA != "" && !tlsOn {
		return errors.New("--client-ca needs TLS")
	}
	if !tlsOn && !isLoopbackAddr(*v.listen) {
		return errors.New("refusing to serve secrets over plain http on a non-loopback address; configure --tls-cert/--tls-key")
	}
	if *v.backend != "file" && *v.backend != "openbao-kv" {
		return errors.New("--secret-backend must be file or openbao-kv")
	}
	needOB := *v.backend == "openbao-kv" || *v.transitKey != "" || *v.anchorTransitKey != ""
	if needOB && *v.obAddr == "" {
		return errors.New("--openbao-addr is required for openbao-kv, --transit-key and --anchor-transit-key")
	}
	if (*v.feedURL == "") != (*v.feedGateID == "") {
		return errors.New("--feed-url and --feed-gate-id go together")
	}
	if *v.anchorFile != "" && (*v.anchorKeyFile == "") == (*v.anchorTransitKey == "") {
		return errors.New("--anchor-file needs exactly one of --anchor-key-file and --anchor-transit-key")
	}
	if *v.anchorFile == "" && (*v.anchorKeyFile != "" || *v.anchorTransitKey != "") {
		return errors.New("an anchor key needs --anchor-file")
	}
	if !*v.production {
		return nil
	}
	var why []string
	if !tlsOn || *v.clientCA == "" {
		why = append(why, "TLS with mandatory client certificates (--tls-cert, --tls-key, --client-ca)")
	}
	if *v.mkFile != "" || *v.passEnv != "" {
		why = append(why, "no in-memory master key (--master-key-file/--passphrase-env are refused; use --transit-key)")
	}
	if *v.backend != "openbao-kv" {
		why = append(why, "--secret-backend openbao-kv")
	}
	if *v.feedURL == "" {
		why = append(why, "the skgate revocation feed (--feed-url, --feed-gate-id)")
	}
	if *v.anchorFile == "" || *v.anchorTransitKey == "" || *v.anchorKeyFile != "" {
		why = append(why, "audit-head anchors signed through OpenBao Transit (--anchor-file, --anchor-transit-key; no --anchor-key-file)")
	}
	if len(why) > 0 {
		return errors.New("--production requires: " + strings.Join(why, "; "))
	}
	return nil
}

func serve(args []string, stderr io.Writer) error {
	f, v := serveFlagSet()
	if err := f.Parse(args); err != nil {
		return err
	}
	if err := validateServe(v); err != nil {
		return err
	}
	tlsOn := *v.cert != ""
	if err := os.MkdirAll(*v.dir, 0o700); err != nil {
		return err
	}
	reg, err := auth.Load(*v.principals)
	if err != nil {
		return err
	}
	if *v.production {
		if b := reg.BearerOnly(); len(b) > 0 {
			return fmt.Errorf("--production: principals without cert_identity are refused: %s", strings.Join(b, ", "))
		}
	}
	gate, err := gateauth.LoadKeySet(*v.gateKeys)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	// OpenBao
	var ob *openbao.Client
	if *v.obAddr != "" {
		tok := os.Getenv("SKVAULT_OPENBAO_TOKEN")
		if *v.obTokenFile != "" {
			if tok, err = readSecretFile(*v.obTokenFile, "OpenBao token"); err != nil {
				return err
			}
		}
		if ob, err = openbao.New(openbao.Config{Addr: *v.obAddr, Token: tok, CAFile: *v.obCA}); err != nil {
			return err
		}
	}

	// secrets: key protection, then backend
	var sealer secretstore.Sealer
	var transitSealer *secretstore.TransitSealer
	if *v.transitKey != "" {
		if transitSealer, err = secretstore.NewTransitSealer(ctx, ob, *v.transitMount, *v.transitKey); err != nil {
			return err
		}
		sealer = transitSealer
	}
	var secrets secretstore.Backend
	switch {
	case *v.backend == "openbao-kv":
		if sealer == nil {
			return errors.New("--secret-backend openbao-kv needs --transit-key (records are sealed with Transit-wrapped data keys)")
		}
		prefix := *v.kvPrefix
		if prefix == "" {
			prefix = "skvault/" + *v.envName
		}
		if secrets, err = secretstore.NewKVStore(ob, *v.kvMount, prefix, sealer); err != nil {
			return err
		}
	case transitSealer != nil:
		if secrets, err = secretstore.OpenTransit(filepath.Join(*v.dir, "secrets.json"), transitSealer); err != nil {
			return err
		}
	default:
		var master []byte
		pass := ""
		if *v.mkFile != "" {
			if master, err = readKeyFile(*v.mkFile); err != nil {
				return err
			}
		} else if pass = os.Getenv(*v.passEnv); pass == "" {
			return fmt.Errorf("environment variable %s is empty", *v.passEnv)
		}
		if secrets, err = secretstore.Open(filepath.Join(*v.dir, "secrets.json"), master, pass); err != nil {
			return err
		}
	}

	leases, err := lease.Open(filepath.Join(*v.dir, "leases.json"))
	if err != nil {
		return err
	}
	defer leases.Close()
	auditPath := filepath.Join(*v.dir, "audit.jsonl")
	al, err := audit.Open(auditPath)
	if err != nil {
		return err
	}

	// audit-head anchors (verified against the audit log before anything else is written to it)
	var anch *anchor.Anchorer
	if *v.anchorFile != "" {
		var signer anchor.Signer
		if *v.anchorTransitKey != "" {
			if signer, err = openbao.NewTransitSigner(ctx, ob, *v.transitMount, *v.anchorTransitKey); err != nil {
				return err
			}
		} else if signer, err = anchor.LoadFileSigner(*v.anchorKeyFile); err != nil {
			return err
		}
		vid := *v.vaultID
		if vid == "" {
			vid = "skvault/" + *v.envName
		}
		if anch, err = anchor.New(anchor.Config{Log: al, AuditPath: auditPath, Sink: *v.anchorFile, Signer: signer, VaultID: vid,
			Environment: *v.envName, Production: *v.production}); err != nil {
			return err
		}
	}

	// skgate revocation feed
	var watcher *revocation.Watcher
	if *v.feedURL != "" {
		pub, kid, err := gate.FeedKey(*v.feedKeyID, time.Now())
		if err != nil {
			return err
		}
		u, err := url.Parse(*v.feedURL)
		if err != nil || u.Host == "" || !(u.Scheme == "https" || (u.Scheme == "http" && openbao.IsLoopbackHost(u.Hostname()))) {
			return errors.New("--feed-url must be https (plain http only to loopback)")
		}
		hc, err := client.HTTPClient(*v.feedCA, *v.feedCert, *v.feedKey)
		if err != nil {
			return err
		}
		tok := ""
		if *v.feedTokenFile != "" {
			if tok, err = readSecretFile(*v.feedTokenFile, "feed token"); err != nil {
				return err
			}
		}
		feed := revfeed.Client{BaseURL: *v.feedURL, Token: tok, HTTPClient: hc,
			Options: revfeed.Options{PublicKey: pub, GateID: *v.feedGateID, RequireProduction: *v.production}}
		if watcher, err = revocation.New(revocation.Config{Feed: feed, StatePath: filepath.Join(*v.dir, "revocation-feed-state.json"), MaxAge: *v.feedMaxAge,
			Leases: leases, Audit: al}); err != nil {
			return err
		}
		fmt.Fprintf(stderr, "skvault: following the revocation feed of gate %q at %s (key %s, max age %s)\n", *v.feedGateID, *v.feedURL, kid, *v.feedMaxAge)
		if err := watcher.Sync(ctx); err != nil {
			// not fatal: the state stays unknown, so redeem and issue fail closed until a sync succeeds
			fmt.Fprintf(stderr, "skvault: first revocation feed sync failed (redeem refused until it succeeds): %v\n", err)
		}
	}

	limiter := ratelimit.New(ratelimit.Config{Rate: *v.redeemRate, Burst: *v.redeemBurst, MaxFailures: *v.lockoutFailures, Window: *v.lockoutWindow, Lockout: *v.lockoutDuration})
	cfg := api.Config{Leases: leases, Secrets: secrets, Audit: al, AuditPath: auditPath, Gate: gate, Principals: reg, Environment: *v.envName,
		Limiter: limiter, RequireClientCert: *v.production, Production: *v.production}
	if watcher != nil {
		cfg.Revocations = watcher
	}
	h, err := api.New(cfg)
	if err != nil {
		return err
	}
	srv := &http.Server{Addr: *v.listen, Handler: h, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: 30 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 16 << 10}
	if tlsOn {
		cfg := &tls.Config{MinVersion: tls.VersionTLS12}
		if *v.clientCA != "" {
			pem, err := os.ReadFile(*v.clientCA)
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
	d := secrets.Describe()
	fmt.Fprintf(stderr, "skvault %s serving environment %q on %s (production=%v tls=%v mtls=%v secrets=%s/%s feed=%v anchors=%v) audit head seq=%d hash=%s\n",
		version, *v.envName, *v.listen, *v.production, tlsOn, *v.clientCA != "", d.Backend, d.KeyProtection, watcher != nil, anch != nil, n, head)
	if watcher != nil {
		go watcher.Run(ctx, *v.feedInterval)
	}
	anchorDone := make(chan struct{})
	if anch != nil {
		go func() {
			defer close(anchorDone)
			anch.Run(ctx, *v.anchorInterval, func(err error) { fmt.Fprintf(stderr, "skvault: audit anchor: %v\n", err) })
		}()
	} else {
		close(anchorDone)
	}
	errc := make(chan error, 1)
	go func() {
		if tlsOn {
			errc <- srv.ListenAndServeTLS(*v.cert, *v.key)
		} else {
			errc <- srv.ListenAndServe()
		}
	}()
	select {
	case err := <-errc:
		stop()
		<-anchorDone
		return err
	case <-ctx.Done():
		sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		err := srv.Shutdown(sctx)
		<-anchorDone
		return err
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
	if len(args) == 0 || (args[0] != "master" && args[0] != "anchor") {
		return errors.New("usage: skvault keygen master|anchor --out <file>")
	}
	f := fs("keygen " + args[0])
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
	if args[0] == "anchor" {
		pub := ed25519.NewKeyFromSeed(raw).Public().(ed25519.PublicKey)
		fmt.Fprintf(stdout, "anchor key written to %s (mode 0600; development only, production signs through OpenBao Transit)\npublic key: %s\n", *out, hex.EncodeToString(pub))
		return fh.Close()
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
	if *c.server == "" || (*c.tokenEnv == "" && *c.cert == "") {
		return nil, errors.New("--server and --token-env (or, for a certificate-only principal, --client-cert/--client-key) are required")
	}
	tok := ""
	if *c.tokenEnv != "" {
		if tok = os.Getenv(*c.tokenEnv); tok == "" {
			return nil, fmt.Errorf("environment variable %s is empty", *c.tokenEnv)
		}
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
		return errors.New("usage: skvault audit verify --file <audit.jsonl> [--head-seq N --head-hash H] [--anchors <file> --anchor-key <file>]")
	}
	f := fs("audit verify")
	file := f.String("file", "", "audit file")
	seq := f.String("head-seq", "", "pinned head sequence")
	hash := f.String("head-hash", "", "pinned head hash")
	anchors := f.String("anchors", "", "signed audit-head anchor sink")
	anchorKey := f.String("anchor-key", "", "file with the anchor public key(s) (hex per line or {\"keys\":[{\"public_key_hex\":...}]})")
	vaultID := f.String("vault-id", "", "expected vault id of the anchors")
	minAnchors := f.Uint64("min-anchors", 0, "pinned number of anchors the sink must hold at least")
	reqProd := f.Bool("require-production", false, "refuse anchors of a non-production server or not signed through OpenBao Transit")
	if err := f.Parse(args[1:]); err != nil {
		return err
	}
	if (*seq == "") != (*hash == "") {
		return errors.New("--head-seq and --head-hash go together")
	}
	if (*anchors == "") != (*anchorKey == "") {
		return errors.New("--anchors and --anchor-key go together")
	}
	if *anchors != "" {
		raw, err := os.ReadFile(*anchorKey)
		if err != nil {
			return err
		}
		keys, err := anchor.ParsePublicKeys(raw)
		if err != nil {
			return err
		}
		rep, err := anchor.Verify(*anchors, *file, anchor.VerifyOptions{PublicKeys: keys, VaultID: *vaultID, MinAnchors: *minAnchors, RequireProduction: *reqProd})
		if err != nil {
			return err
		}
		fmt.Fprintf(stdout, "ok: %d anchors verified; the audit log (%d events, head %s) contains every anchored head (last anchored seq %d)\n",
			rep.Anchors, rep.AuditEvents, rep.AuditHead, rep.LastAuditSeq)
		if *seq == "" {
			return nil
		}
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
