package cli

import (
	"fmt"
	"io"
	"strings"

	"github.com/abcubed3/ucp-ap2-go/ap2"
	"github.com/abcubed3/ucp-ap2-go/ucp"
	"github.com/abcubed3/ucp-ap2-go/ucp/google"
)

type versionOutput struct {
	CLIVersion            string   `json:"cli_version"`
	UCPSpecVersion        string   `json:"ucp_spec_version"`
	AP2SpecVersion        string   `json:"ap2_spec_version"`
	GoogleProfileVersions []string `json:"google_profile_versions"`
}

func runVersion(args []string, stdout, stderr io.Writer) int {
	usage := func(w io.Writer) {
		_, _ = fmt.Fprint(w, `Usage:
  ucp version [--json]

Print the ucp CLI version, UCP and AP2 specification versions, and supported
Google UCP profile versions.

Flags:
  --json  Emit structured JSON output
`)
	}
	fs := newFlagSet("ucp version")

	jsonOut := fs.Bool("json", false, "Emit structured JSON output")
	if code, done := parseFlags(fs, args, stdout, stderr, usage); done {
		return code
	}
	if fs.NArg() > 0 {
		_, _ = fmt.Fprintf(stderr, "ucp version: unexpected arguments: %s\n", strings.Join(fs.Args(), " "))
		return ExitUsage
	}

	out := versionOutput{
		CLIVersion:     resolvedCLIVersion(),
		UCPSpecVersion: ucp.SpecVersion,
		AP2SpecVersion: ap2.SpecVersion,
		GoogleProfileVersions: []string{
			google.Version20260825,
			google.Version20260408,
			google.Version20260123,
			google.Version20260111,
		},
	}

	if *jsonOut {
		if err := writeJSON(stdout, out); err != nil {
			_, _ = fmt.Fprintf(stderr, "ucp version: writing JSON output: %v\n", err)
			return ExitError
		}
		return ExitOK
	}

	_, _ = fmt.Fprintf(stdout, "ucp CLI:                 %s\n", out.CLIVersion)
	_, _ = fmt.Fprintf(stdout, "UCP spec version:        %s\n", out.UCPSpecVersion)
	_, _ = fmt.Fprintf(stdout, "AP2 spec version:        %s\n", out.AP2SpecVersion)
	_, _ = fmt.Fprintf(stdout, "Google profile versions: %s\n", strings.Join(out.GoogleProfileVersions, ", "))
	return ExitOK
}
