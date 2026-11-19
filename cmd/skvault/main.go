package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"time"

	"github.com/domehahn/skvault/pkg/audit"
	"github.com/domehahn/skvault/pkg/crypto"
	"github.com/domehahn/skvault/pkg/lease"
)

const version = "0.1.0"

func main() {
	if len(os.Args) < 2 {
		printUsage()
		os.Exit(1)
	}

	cmd := os.Args[1]
	switch cmd {
	case "version":
		fmt.Printf("skvault version %s\n", version)
	case "encrypt":
		handleEncrypt(os.Args[2:])
	case "lease":
		handleLease(os.Args[2:])
	default:
		fmt.Fprintf(os.Stderr, "unknown command: %s\n", cmd)
		printUsage()
		os.Exit(1)
	}
}

func printUsage() {
	fmt.Println(`skvault — Zero-Trust Ephemeral Credential Broker for AI Agent Skills

Usage:
  skvault encrypt --passphrase <key> --secret <plaintext>
  skvault lease create --secret <name> --skill <digest> --domain <domain> [--ttl <minutes>] [--uses <n>]
  skvault version`)
}

func handleEncrypt(args []string) {
	fs := flag.NewFlagSet("encrypt", flag.ExitOnError)
	pass := fs.String("passphrase", "", "Encryption passphrase")
	secret := fs.String("secret", "", "Plaintext secret")
	_ = fs.Parse(args)

	if *pass == "" || *secret == "" {
		fmt.Fprintln(os.Stderr, "both --passphrase and --secret are required")
		os.Exit(1)
	}

	key := crypto.DeriveKey(*pass, "skvault-default-salt")
	ciphertext, err := crypto.Encrypt([]byte(*secret), key)
	if err != nil {
		fmt.Fprintf(os.Stderr, "encryption error: %v\n", err)
		os.Exit(1)
	}

	res := map[string]string{
		"ciphertext": ciphertext,
		"algorithm":  "AES-256-GCM",
	}
	out, _ := json.MarshalIndent(res, "", "  ")
	fmt.Println(string(out))
}

func handleLease(args []string) {
	if len(args) == 0 {
		fmt.Println("usage: skvault lease [create|verify]")
		return
	}
	sub := args[0]
	if sub == "create" {
		fs := flag.NewFlagSet("lease create", flag.ExitOnError)
		secret := fs.String("secret", "", "Secret name")
		skill := fs.String("skill", "", "Bound skill digest")
		domain := fs.String("domain", "", "Allowed egress domain")
		ttlMin := fs.Int("ttl", 15, "TTL in minutes")
		uses := fs.Int("uses", 5, "Maximum uses")
		_ = fs.Parse(args[1:])

		mgr := lease.NewManager()
		l, err := mgr.Create(*secret, *skill, *domain, time.Duration(*ttlMin)*time.Minute, *uses)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error creating lease: %v\n", err)
			os.Exit(1)
		}

		evt := audit.CreateEvent("ISSUE", l.LeaseID, l.SkillDigest, l.SecretName, "ephemeral token issued", "genesis")
		_ = evt

		out, _ := json.MarshalIndent(l, "", "  ")
		fmt.Println(string(out))
	}
}
