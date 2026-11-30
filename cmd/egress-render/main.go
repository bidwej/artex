// Command egress-render renders the egress proxy ACL from the validated
// allowlist (config/egress.yaml) so the sandbox proxy and the Go matcher can
// never disagree: both are generated from the one source of truth.
//
//	go run ./cmd/egress-render -in config/egress.yaml -out sandbox/squid.conf
package main

import (
	"flag"
	"fmt"
	"log"
	"os"

	"github.com/Autumn-27/artex/sandbox"
)

func main() {
	in := flag.String("in", "config/egress.yaml", "egress allowlist YAML")
	out := flag.String("out", "sandbox/squid.conf", "rendered squid config")
	flag.Parse()

	cfg, err := sandbox.Load(*in)
	if err != nil {
		log.Fatalf("egress-render: %v", err)
	}
	if err := os.MkdirAll(dirOf(*out), 0o755); err != nil {
		log.Fatalf("egress-render: %v", err)
	}
	if err := os.WriteFile(*out, []byte(cfg.SquidConf()), 0o644); err != nil {
		log.Fatalf("egress-render: %v", err)
	}
	fmt.Printf("egress-render: %d rule(s) -> %s\n", len(cfg.Allow), *out)
}

func dirOf(path string) string {
	for i := len(path) - 1; i >= 0; i-- {
		if path[i] == '/' || path[i] == '\\' {
			return path[:i]
		}
	}
	return "."
}
