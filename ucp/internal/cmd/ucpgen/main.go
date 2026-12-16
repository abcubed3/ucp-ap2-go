// Command ucpgen generates deterministic Go domain structs and validators from
// UCP JSON Schema snapshots, lock.json, and an optional Go-hints overlay file.
package main

import (
	"flag"
	"fmt"
	"os"
)

func main() {
	specDir := flag.String("spec", "../spec/2026-08-25", "path to versioned ucp spec directory containing lock.json and schemas/")
	specRoot := flag.String("spec-root", "../spec", "path to ucp spec root directory containing versioned subdirectories")
	draftSpecDir := flag.String("draft-spec", "", "optional path to draft ucp spec directory containing lock.json and schemas/")
	overlayPath := flag.String("overlay", "", "optional path to JSON overlay config for Go-specific generation hints")
	outDir := flag.String("out", ".", "output directory for generated *_gen.go files")
	flag.Parse()

	if err := GenerateWithDraftOverlay(*specDir, *specRoot, *draftSpecDir, *overlayPath, *outDir); err != nil {
		fmt.Fprintf(os.Stderr, "ucpgen: %v\n", err)
		os.Exit(1)
	}
}
