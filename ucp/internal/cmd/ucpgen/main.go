// Command ucpgen generates deterministic Go domain structs and validators from
// UCP 2026-08-25 JSON Schema snapshots and ucp-lock.json.
package main

import (
	"flag"
	"fmt"
	"os"
)

func main() {
	specDir := flag.String("spec", "../spec", "path to ucp spec directory containing ucp-lock.json and schemas/")
	outDir := flag.String("out", ".", "output directory for generated *_gen.go files")
	flag.Parse()

	if err := Generate(*specDir, *outDir); err != nil {
		fmt.Fprintf(os.Stderr, "ucpgen: %v\n", err)
		os.Exit(1)
	}
}
