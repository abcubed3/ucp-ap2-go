package cli

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"fmt"
	"io"
	"path/filepath"
	"strings"

	"github.com/abcubed3/ucp-ap2-go/ucp/schema"
	"github.com/abcubed3/ucp-ap2-go/ucp/signing"
)

type keygenOutput struct {
	KeyID   string            `json:"kid"`
	KeyFile string            `json:"key_file"`
	JWKFile string            `json:"jwk_file,omitzero"`
	JWK     schema.SigningKey `json:"jwk"`
}

func runKeygen(args []string, stdout, stderr io.Writer) int {
	usage := func(w io.Writer) {
		_, _ = fmt.Fprint(w, `Usage:
  ucp keygen --out-key <path> [--out-jwk <path>] [--kid <id>] [--force] [--json]

Generate an ECDSA P-256 signing keypair for /.well-known/ucp signing keys,
RFC 9421 HTTP message signing, and AP2 merchant_authorization.

Flags:
  --kid <id>        Key ID (kid) for the public JWK (default "merchant-key-1")
  --out-key <path>  Output path for PKCS#8 PEM private key (written with 0600 permissions) [required]
  --out-jwk <path>  Output path for public JWK JSON (0644); prints JWK to stdout if omitted
  --force           Overwrite existing key/JWK files if present
  --json            Print structured JSON summary to stdout
`)
	}
	fs := newFlagSet("ucp keygen")

	kid := fs.String("kid", "merchant-key-1", "Key ID (kid) for the public JWK")
	outKey := fs.String("out-key", "", "Output path for PKCS#8 PEM private key (0600)")
	outJWK := fs.String("out-jwk", "", "Output path for public JWK JSON (0644; stdout if omitted)")
	force := fs.Bool("force", false, "Overwrite existing files")
	jsonOut := fs.Bool("json", false, "Emit structured JSON output")

	if code, done := parseFlags(fs, args, stdout, stderr, usage); done {
		return code
	}
	if fs.NArg() > 0 {
		_, _ = fmt.Fprintf(stderr, "ucp keygen: unexpected arguments: %s\n", strings.Join(fs.Args(), " "))
		return ExitUsage
	}

	keyID := strings.TrimSpace(*kid)
	if keyID == "" {
		_, _ = fmt.Fprintln(stderr, "ucp keygen: --kid must not be empty")
		return ExitUsage
	}
	keyPath := strings.TrimSpace(*outKey)
	if keyPath == "" {
		_, _ = fmt.Fprintln(stderr, "ucp keygen: --out-key is required (private keys are never printed to stdout)")
		return ExitUsage
	}
	if keyPath == "-" {
		_, _ = fmt.Fprintln(stderr, `ucp keygen: "-" is not supported for --out-key (private keys are never printed to stdout)`)
		return ExitUsage
	}
	jwkPath := strings.TrimSpace(*outJWK)
	if jwkPath == "-" {
		_, _ = fmt.Fprintln(stderr, `ucp keygen: "-" is not supported for --out-jwk (omit --out-jwk to print the public JWK to stdout)`)
		return ExitUsage
	}
	if jwkPath != "" && filepath.Clean(keyPath) == filepath.Clean(jwkPath) {
		_, _ = fmt.Fprintln(stderr, "ucp keygen: --out-key and --out-jwk must be different paths")
		return ExitUsage
	}

	// Check destination files before writing anything so we never leave partial output.
	if err := ensureCanWrite(keyPath, *force); err != nil {
		_, _ = fmt.Fprintf(stderr, "ucp keygen: %v\n", err)
		return ExitError
	}
	if jwkPath != "" {
		if err := ensureCanWrite(jwkPath, *force); err != nil {
			_, _ = fmt.Fprintf(stderr, "ucp keygen: %v\n", err)
			return ExitError
		}
	}

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "ucp keygen: generating P-256 key: %v\n", err)
		return ExitError
	}

	jwk, err := signing.ECDSAPublicKeyToJWK(keyID, &priv.PublicKey)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "ucp keygen: encoding public JWK: %v\n", err)
		return ExitError
	}

	pemBytes, err := encodePrivateKeyPEM(priv)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "ucp keygen: %v\n", err)
		return ExitError
	}

	jwkBytes, err := marshalPrettyJSON(jwk)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "ucp keygen: marshaling public JWK: %v\n", err)
		return ExitError
	}

	if err := writeFileChecked(keyPath, pemBytes, 0o600, *force); err != nil {
		_, _ = fmt.Fprintf(stderr, "ucp keygen: %v\n", err)
		return ExitError
	}

	if jwkPath != "" {
		if err := writeFileChecked(jwkPath, jwkBytes, 0o644, *force); err != nil {
			_, _ = fmt.Fprintf(stderr, "ucp keygen: %v\n", err)
			return ExitError
		}
		if *jsonOut {
			if err := writeJSON(stdout, keygenOutput{
				KeyID:   keyID,
				KeyFile: keyPath,
				JWKFile: jwkPath,
				JWK:     jwk,
			}); err != nil {
				_, _ = fmt.Fprintf(stderr, "ucp keygen: writing output: %v\n", err)
				return ExitError
			}
			return ExitOK
		}
		_, _ = fmt.Fprintf(stdout, "Generated ECDSA P-256 signing keypair (kid=%s)\n", keyID)
		_, _ = fmt.Fprintf(stdout, "  Private key (0600): %s\n", keyPath)
		_, _ = fmt.Fprintf(stdout, "  Public JWK  (0644): %s\n", jwkPath)
		return ExitOK
	}

	if *jsonOut {
		if err := writeJSON(stdout, keygenOutput{
			KeyID:   keyID,
			KeyFile: keyPath,
			JWK:     jwk,
		}); err != nil {
			_, _ = fmt.Fprintf(stderr, "ucp keygen: writing output: %v\n", err)
			return ExitError
		}
		return ExitOK
	}

	if _, err := stdout.Write(jwkBytes); err != nil {
		_, _ = fmt.Fprintf(stderr, "ucp keygen: writing JWK to stdout: %v\n", err)
		return ExitError
	}
	return ExitOK
}
