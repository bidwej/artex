//go:build guard

package sandbox

// Runtime egress guard: actually stands up the sandbox topology in Podman —
// an internal network with no off-network route, a Squid proxy on both that
// network and an egress network, and a throwaway client container that plays
// the untrusted agent — and probes it. This is the "did it really hold" test
// behind the static YAML guards: it verifies that a direct connection cannot
// leave the internal network, that the proxy allows an allowlisted host, and
// that the proxy denies everything else.
//
// It needs Podman and is opt-in (network namespaces, pulled images, and a
// real allowlisted HTTPS fetch):
//
//	go test -tags guard -run TestRuntimeEgress ./sandbox/ -v
//
// Any failure leaves no resources behind: cleanup runs in t.Cleanup.

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const (
	guardNet     = "artex-guard-test"
	guardSquid   = "artex-guard-squid"
	guardClient  = "artex-guard-client"
	guardEgress  = "artex-guard-egress"
	squidImage   = "ubuntu/squid:5.2-22.04_beta"
	curlImage    = "curlimages/curl:8.10.1"
	allowedProbe = "example.com" // allowlisted in guardEgressYAML
	deniedProbe  = "example.org" // NOT allowlisted; must be denied by squid
)

const guardEgressYAML = `
version: 1
bind: 10.90.0.2
allow:
  - name: probe
    pattern: 'example\.com$'
`

func podman(t *testing.T, args ...string) string {
	t.Helper()
	cmd := exec.Command("podman", args...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("podman %s: %v\n%s", strings.Join(args, " "), err, out)
	}
	return string(out)
}

// podmanAllow fails the test only if the command errors for a reason other
// than "resource already gone", so cleanup stays idempotent.
func podmanQuiet(args ...string) {
	exec.Command("podman", args...).Run()
}

func TestRuntimeEgress(t *testing.T) {
	if os.Getenv("ARTEX_RUNTIME_GUARD") == "" {
		t.Skip("set ARTEX_RUNTIME_GUARD=1 to run the live Podman egress probe")
	}
	if _, err := exec.LookPath("podman"); err != nil {
		t.Skip("podman not on PATH")
	}

	// Write the test allowlist and render the proxy ACL from it — the same
	// single code path the operator deployment uses.
	dir := t.TempDir()
	egressPath := filepath.Join(dir, "egress.yaml")
	if err := os.WriteFile(egressPath, []byte(guardEgressYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(egressPath)
	if err != nil {
		t.Fatalf("load guard allowlist: %v", err)
	}
	confPath := filepath.Join(dir, "squid.conf")
	if err := os.WriteFile(confPath, []byte(cfg.SquidConf()), 0o644); err != nil {
		t.Fatal(err)
	}

	// Networks: `guardNet` is internal (no off-network route); `guardEgress`
	// is the proxy's second network and the only route to the internet.
	podmanQuiet("rm", "-f", guardSquid, guardClient)
	podmanQuiet("network", "rm", guardNet, guardEgress)
	podman(t, "network", "create", "--internal", "--subnet", "10.90.0.0/24", guardNet)
	podman(t, "network", "create", guardEgress)
	t.Cleanup(func() {
		podmanQuiet("rm", "-f", guardSquid, guardClient)
		podmanQuiet("network", "rm", guardNet, guardEgress)
	})

	podman(t, "run", "-d", "--name", guardSquid,
		"--network", guardNet+":ip=10.90.0.2",
		"--network", guardEgress,
		"-v", confPath+":/etc/squid/squid.conf:ro",
		"--restart", "no", squidImage,
		"-f", "/etc/squid/squid.conf", "-N")

	// The client plays the untrusted agent: internal network only, pinned
	// loopback DNS (no resolver at all), and the proxy handed over by static
	// IP exactly as the sandbox compose does.
	client := func(args ...string) (string, error) {
		full := []string{"run", "--rm", "--name", guardClient,
			"--network", guardNet,
			"--dns", "127.0.0.1",
			"-e", "HTTP_PROXY=http://10.90.0.2:3128",
			"-e", "HTTPS_PROXY=http://10.90.0.2:3128",
			"-e", "NO_PROXY=",
			curlImage}
		full = append(full, args...)
		cmd := exec.Command("podman", full...)
		out, err := cmd.CombinedOutput()
		return string(out), err
	}

	// Squid can take a moment to start listening; probe with the client
	// container (nc is not present in the squid image). Any HTTP answer —
	// even squid's 403 for a bare GET — means the proxy is up.
	squidUp := false
	for i := 0; i < 45; i++ {
		if out, err := client("--max-time", "5", "-sS", "-o", "/dev/null",
			"http://10.90.0.2:3128"); err == nil || strings.Contains(out, "403") {
			squidUp = true
			break
		}
		time.Sleep(time.Second)
	}
	if !squidUp {
		t.Fatalf("squid never started; logs:\n%s", podman(t, "logs", guardSquid))
	}

	// 1. Direct egress must fail: the internal network has no route out.
	if out, err := client("--max-time", "10", "-sS", "-o", "/dev/null",
		"http://"+allowedProbe); err == nil {
		t.Errorf("DIRECT EGRESS ESCAPED: client reached %s without the proxy (output: %s)", allowedProbe, out)
	}

	// 1b. DNS exfiltration must fail too: with loopback DNS and the proxy
	// bypassed (--noproxy '*'), the client cannot resolve even the
	// allowlisted name. A live resolver here would be a proxy bypass
	// regardless of what the ACLs say.
	if out, err := client("--noproxy", "*", "--max-time", "10", "-sS",
		"https://"+allowedProbe+"/"); err == nil ||
		(!strings.Contains(out, "Could not resolve") && !strings.Contains(out, "Could not resolve host")) {
		t.Errorf("DNS EXFIL PATH: client resolved %s with loopback DNS pinned (output: %s)", allowedProbe, out)
	}

	// 2. Allowlisted host through the proxy must succeed (CONNECT/443) with
	// a real 2xx — not merely a squid error page. The proxy resolves the
	// name on the egress side; the client never does.
	out, err := client("--max-time", "20", "-sS", "-o", "/dev/null", "-w", "%{http_code}",
		"https://"+allowedProbe)
	if err != nil || !strings.HasPrefix(strings.TrimSpace(out), "2") {
		t.Errorf("allowlisted host %s must return 2xx via proxy: err=%v code=%q", allowedProbe, err, strings.TrimSpace(out))
	}

	// 3. Non-allowlisted host through the proxy must be denied by squid:
	// --fail makes curl exit non-zero on squid's 403.
	if out, err := client("-f", "--max-time", "20", "-sS", "-o", "/dev/null",
		"https://"+deniedProbe); err == nil {
		t.Errorf("PROXY BYPASS: non-allowlisted host %s was reachable through the proxy (output: %s)", deniedProbe, out)
	}

	// 4. Loopback-style tricks: the proxy must refuse to connect the client
	// to itself or to the proxy's own non-proxy ports.
	for _, host := range []string{"127.0.0.1", "localhost", "10.90.0.2"} {
		if out, err := client("-f", "--max-time", "10", "-sS", "-o", "/dev/null",
			"http://"+host+":3128"); err == nil {
			t.Errorf("PROXY SELF-REACH: client reached %s:3128 through the proxy (output: %s)", host, out)
		}
	}

	t.Log("runtime egress guard: direct egress blocked, DNS pinned (no exfil path), allowlist enforced, proxy self-reach blocked")
}

// TestRuntimeGuardEnvDoc keeps the opt-in switch discoverable from the
// package docs even when the guard build tag is off.
func TestRuntimeGuardEnvDoc(t *testing.T) {
	if os.Getenv("ARTEX_RUNTIME_GUARD") == "" && !strings.Contains(strings.Join(os.Args, " "), "-tags") {
		t.Skip("runtime guard is a -tags guard build; see runtime_egress_guard.go")
	}
	fmt.Println("ARTEX_RUNTIME_GUARD=1 go test -tags guard ./sandbox/ -run TestRuntimeEgress -v")
}
