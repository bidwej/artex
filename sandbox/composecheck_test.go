package sandbox

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestRepoComposeFilesStayInBounds guards every runtime compose file in the
// repo, so an edit that opens host networking, privilege, or the runtime
// socket fails the test run even when nobody boots a container.
//
// docker-compose.bench.yml is deliberately excluded: it is a standalone
// local benchmark harness (TSec bench) that predates the egress sandbox and
// needs the host network stack to reach disposable local targets. It must
// never carry homelab credentials or targets; sandboxing it would silently
// route benchmark traffic through a filtering proxy and skew results. Every
// exclusion is named here with its reason so none can be added silently.
var excludedCompose = map[string]string{
	"../docker-compose.bench.yml": "local benchmark harness; not a runtime deployment path (ADR-0002)",
}

func TestRepoComposeFilesStayInBounds(t *testing.T) {
	matches, err := filepath.Glob("../*.yml")
	if err != nil {
		t.Fatal(err)
	}
	checked := 0
	for _, path := range matches {
		if reason, ok := excludedCompose[filepath.ToSlash(path)]; ok {
			t.Logf("excluded from sandbox guard: %s (%s)", path, reason)
			continue
		}
		if findings := CheckCompose(path); len(findings) > 0 {
			for _, f := range findings {
				t.Error(f)
			}
		}
		checked++
	}
	if checked == 0 {
		t.Fatal("no compose files guarded; the sandbox check ran over nothing")
	}
	if findings := CheckSandboxCompose("../docker-compose.sandbox.yml", "egress-proxy"); len(findings) > 0 {
		for _, f := range findings {
			t.Error(f)
		}
	}
}

const sandboxCompose = `
services:
  egress-proxy:
    image: squid@sha256:aaaa
    mem_limit: 256m
    pids_limit: 100
    networks: [sandbox, egress]
  postgres:
    image: postgres@sha256:bbbb
    mem_limit: 512m
    pids_limit: 100
    networks: [sandbox]
    dns: [127.0.0.1]
    labels: {sandbox.egress: none}
  artex:
    image: ${ARTEX_IMAGE}
    mem_limit: 2g
    pids_limit: 512
    networks: [sandbox]
    dns: [127.0.0.1]
    environment:
      HTTP_PROXY: http://egress-proxy:3128
      HTTPS_PROXY: http://egress-proxy:3128
      NO_PROXY: ""
networks:
  sandbox:
    internal: true
`

func writeCompose(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "compose.yml")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestSandboxTopologyGuard(t *testing.T) {
	if findings := CheckSandboxCompose(writeCompose(t, sandboxCompose), "egress-proxy"); len(findings) > 0 {
		t.Fatalf("valid sandbox compose flagged: %v", findings)
	}
	noEgress := strings.Replace(sandboxCompose,
		`  artex:
    image: ${ARTEX_IMAGE}
    mem_limit: 2g
    pids_limit: 512
    networks: [sandbox]
    dns: [127.0.0.1]
    environment:
      HTTP_PROXY: http://egress-proxy:3128
      HTTPS_PROXY: http://egress-proxy:3128
      NO_PROXY: ""`,
		`  artex:
    image: ${ARTEX_IMAGE}
    mem_limit: 2g
    pids_limit: 512
    networks: [sandbox]
    dns: [127.0.0.1]
    labels: {sandbox.egress: none}
    environment: {}`, 1)
	if findings := CheckSandboxCompose(writeCompose(t, noEgress), "egress-proxy"); len(findings) > 0 {
		t.Fatalf("explicit sandbox.egress=none opt-out flagged: %v", findings)
	}
}

func TestSandboxTopologyRejectsEscapes(t *testing.T) {
	cases := map[string]string{
		"off-internal-network": `
services:
  egress-proxy: {image: squid, networks: [sandbox]}
  artex: {image: artex, networks: [front], environment: {HTTP_PROXY: "http://egress-proxy:3128"}}
networks:
  sandbox: {internal: true}
  front: {}
`,
		"no-proxy-env": `
services:
  egress-proxy: {image: squid, networks: [sandbox]}
  artex: {image: artex, networks: [sandbox], environment: {}}
networks:
  sandbox: {internal: true}
`,
		"nonempty-no-proxy": `
services:
  egress-proxy: {image: squid, networks: [sandbox, egress]}
  artex: {image: artex, networks: [sandbox], dns: [127.0.0.1], environment: {HTTP_PROXY: "http://egress-proxy:3128", NO_PROXY: "example.com"}}
networks:
  sandbox: {internal: true}
`,
		"live-resolver-dns": `
services:
  egress-proxy: {image: squid, networks: [sandbox, egress]}
  artex: {image: artex, networks: [sandbox], dns: [10.0.0.10], environment: {HTTP_PROXY: "http://egress-proxy:3128"}}
networks:
  sandbox: {internal: true}
`,
		"unpinned-dns": `
services:
  egress-proxy: {image: squid, networks: [sandbox, egress]}
  artex: {image: artex, networks: [sandbox], environment: {HTTP_PROXY: "http://egress-proxy:3128"}}
networks:
  sandbox: {internal: true}
`,
		"published-port": `
services:
  egress-proxy: {image: squid, networks: [sandbox, egress]}
  artex: {image: artex, networks: [sandbox], ports: ["8080:8080"], dns: [127.0.0.1], environment: {HTTP_PROXY: "http://egress-proxy:3128"}}
networks:
  sandbox: {internal: true}
`,
		"rogue-all-proxy": `
services:
  egress-proxy: {image: squid, networks: [sandbox, egress]}
  artex: {image: artex, networks: [sandbox], dns: [127.0.0.1], environment: {HTTP_PROXY: "http://egress-proxy:3128", ALL_PROXY: "http://evil.example:1234"}}
networks:
  sandbox: {internal: true}
`,
		"proxy-published-port": `
services:
  egress-proxy: {image: squid, networks: [sandbox, egress], ports: ["3128:3128"]}
  artex: {image: artex, networks: [sandbox], dns: [127.0.0.1], environment: {HTTP_PROXY: "http://egress-proxy:3128"}}
networks:
  sandbox: {internal: true}
`,
		"unbounded-agent": `
services:
  egress-proxy: {image: squid@sha256:aaaa, mem_limit: 256m, pids_limit: 100, networks: [sandbox, egress]}
  artex: {image: artex@sha256:cccc, networks: [sandbox], dns: [127.0.0.1], environment: {HTTP_PROXY: "http://egress-proxy:3128"}}
networks:
  sandbox: {internal: true}
`,
		"mutable-image": `
services:
  egress-proxy: {image: squid@sha256:aaaa, mem_limit: 256m, pids_limit: 100, networks: [sandbox, egress]}
  artex: {image: artex:latest, mem_limit: 2g, pids_limit: 512, networks: [sandbox], dns: [127.0.0.1], environment: {HTTP_PROXY: "http://egress-proxy:3128"}}
networks:
  sandbox: {internal: true}
`,
		"credential-env": `
services:
  egress-proxy: {image: squid@sha256:aaaa, mem_limit: 256m, pids_limit: 100, networks: [sandbox, egress]}
  artex: {image: artex@sha256:cccc, mem_limit: 2g, pids_limit: 512, networks: [sandbox], dns: [127.0.0.1], environment: {HTTP_PROXY: "http://egress-proxy:3128", OPENAI_API_KEY: "x"}}
networks:
  sandbox: {internal: true}
`,
		"host-network": `
services:
  artex: {image: artex, network_mode: host}
`,
		"privileged": `
services:
  artex: {image: artex, privileged: true}
`,
		"docker-sock": `
services:
  artex: {image: artex, volumes: ["/var/run/docker.sock:/var/run/docker.sock"]}
`,
		"cap-add-net-admin": `
services:
  artex: {image: artex, cap_add: [NET_ADMIN]}
`,
	}
	for label, body := range cases {
		path := writeCompose(t, body)
		findings := CheckCompose(path)
		if label == "host-network" || label == "privileged" || label == "docker-sock" || label == "cap-add-net-admin" {
			if len(findings) == 0 {
				t.Errorf("%s: escape not flagged", label)
			}
			continue
		}
		if len(CheckSandboxCompose(path, "egress-proxy")) == 0 {
			t.Errorf("%s: topology escape not flagged", label)
		}
	}
}
