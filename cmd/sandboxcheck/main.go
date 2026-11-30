// Command sandboxcheck is the operator-facing preflight guard: it validates
// the egress allowlist and every compose file before anyone boots a container,
// so a bad config fails here instead of slipping onto a live network.
//
//	go run ./cmd/sandboxcheck [-egress config/egress.yaml]
package main

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"

	"github.com/Autumn-27/artex/sandbox"
)

func main() {
	egress := flag.String("egress", "config/egress.yaml", "egress allowlist YAML")
	flag.Parse()

	failed := false

	if _, err := sandbox.Load(*egress); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			fmt.Printf("sandboxcheck: %s not present (deny-by-default proxy config would deny everything)\n", *egress)
		} else {
			fmt.Printf("sandboxcheck: FAIL %v\n", err)
			failed = true
		}
	} else {
		fmt.Printf("sandboxcheck: %s ok\n", *egress)
	}

	matches, _ := filepath.Glob("*.yml")
	excluded := map[string]string{
		"docker-compose.bench.yml": "local benchmark harness; not a runtime deployment path (ADR-0002)",
	}
	for _, path := range matches {
		if reason, ok := excluded[filepath.ToSlash(path)]; ok {
			fmt.Printf("sandboxcheck: excluded %s (%s)\n", path, reason)
			continue
		}
		for _, finding := range sandbox.CheckCompose(path) {
			fmt.Printf("sandboxcheck: FAIL %s\n", finding)
			failed = true
		}
	}
	if findings := sandbox.CheckSandboxCompose("docker-compose.sandbox.yml", "egress-proxy"); len(findings) > 0 {
		for _, f := range findings {
			fmt.Printf("sandboxcheck: FAIL %s\n", f)
		}
		failed = true
	}

	if failed {
		os.Exit(1)
	}
	fmt.Println("sandboxcheck: ok")
}
