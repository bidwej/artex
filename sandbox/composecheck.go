package sandbox

import (
	"fmt"
	"os"
	"regexp"
	"strings"

	"gopkg.in/yaml.v3"
)

// composeFile is the minimal docker-compose shape the guard inspects.
type composeFile struct {
	Services map[string]composeService `yaml:"services"`
	Networks map[string]composeNetwork `yaml:"networks"`
}

type composeService struct {
	Image       string            `yaml:"image"`
	NetworkMode string            `yaml:"network_mode"`
	Privileged  bool              `yaml:"privileged"`
	Pid         string            `yaml:"pid"`
	CapAdd      []string          `yaml:"cap_add"`
	Volumes     []any             `yaml:"volumes"`
	Networks    any               `yaml:"networks"` // list or map form
	Ports       []any             `yaml:"ports"`
	Environment map[string]string `yaml:"environment"`
	// MemLimit and PidsLimit bound a runaway untrusted process. The sandbox
	// guard requires both on every service: an unbounded agent can starve the
	// host even with no network route.
	MemLimit  any `yaml:"mem_limit"`
	PidsLimit int `yaml:"pids_limit"`
	// DNS is the container resolver list. Sandboxed services must pin it to
	// loopback: with no working resolver there is no DNS-exfiltration path
	// around the proxy (the proxy resolves names on the egress side).
	DNS []string `yaml:"dns"`
	// Labels is the compose `labels:` map; sandbox.egress=none opts a service
	// out of the HTTP_PROXY requirement (e.g. postgres, which never makes
	// outbound HTTP calls). The opt-out is per-service and explicit so a
	// missing proxy route can never be silent.
	Labels map[string]string `yaml:"labels"`
}

type composeNetwork struct {
	Internal bool `yaml:"internal"`
}

type networkRef struct {
	name string
	ip   string
}

// networkRefs accepts both compose forms: `networks: [a, b]` (list) and
// `networks: {a: {ipv4_address: …}}` (map with per-network settings).
func networkRefs(v any) []networkRef {
	switch t := v.(type) {
	case []any:
		out := make([]networkRef, 0, len(t))
		for _, item := range t {
			if s, ok := item.(string); ok {
				out = append(out, networkRef{name: s})
			}
		}
		return out
	case map[string]any:
		out := make([]networkRef, 0, len(t))
		for name, raw := range t {
			ref := networkRef{name: name}
			if m, ok := raw.(map[string]any); ok {
				if ip, ok := m["ipv4_address"].(string); ok {
					ref.ip = ip
				}
			}
			out = append(out, ref)
		}
		return out
	}
	return nil
}

// networkNames is networkRefs projected to names.
func networkNames(v any) []string {
	refs := networkRefs(v)
	out := make([]string, 0, len(refs))
	for _, r := range refs {
		out = append(out, r.name)
	}
	return out
}

// escapeCaps are capabilities that let an untrusted process rewrite the
// network namespace it was sandboxed into (routes, raw packets) or load
// kernel state — any one of them voids the egress boundary.
var escapeCaps = map[string]bool{
	"NET_ADMIN": true,
	"NET_RAW":   true,
	"SYS_ADMIN": true,
}

// CheckCompose statically guards one compose file against sandbox escapes.
// These checks exist so a sandbox slip is caught at test time even when no
// container is running — the failure lands in CI, not on a live network.
func CheckCompose(path string) []string {
	data, err := os.ReadFile(path)
	if err != nil {
		return []string{fmt.Sprintf("%s: read: %v", path, err)}
	}
	var cf composeFile
	if err := yaml.Unmarshal(data, &cf); err != nil {
		return []string{fmt.Sprintf("%s: parse: %v", path, err)}
	}
	var out []string
	for name, svc := range cf.Services {
		where := fmt.Sprintf("%s: service %q", path, name)
		if svc.NetworkMode == "host" || svc.Pid == "host" {
			out = append(out, where+": host network/pid namespace escapes the egress sandbox")
		}
		if svc.Privileged {
			out = append(out, where+": privileged containers can rewrite network rules")
		}
		for _, cap := range svc.CapAdd {
			if escapeCaps[strings.ToUpper(cap)] {
				out = append(out, where+": cap_add "+cap+" can rewrite the sandboxed network namespace")
			}
		}
		for _, v := range svc.Volumes {
			s, ok := v.(string)
			if !ok {
				continue
			}
			if strings.Contains(s, "docker.sock") {
				out = append(out, where+": mounting the container runtime socket lets the agent rejoin the host network")
			}
		}
	}
	return out
}

// reCredentialEnv matches environment variable names that would hand a
// secret to the untrusted agent process: API keys, tokens, passwords.
// Values don't matter — the name alone is rejected, empty or not, so a
// rotated-in key cannot ride along unnoticed.
var reCredentialEnv = regexp.MustCompile(`(?i)(_KEY$|_TOKEN$|_SECRET$|_PASSWORD$|^PASSWORD$)`)

// CheckSandboxCompose additionally verifies the sandboxed compose topology:
// every service except the egress proxy must sit on an internal network and
// carry HTTP(S)_PROXY pointing at the proxy — no direct off-network route.
func CheckSandboxCompose(path string, proxyService string) []string {
	data, err := os.ReadFile(path)
	if err != nil {
		return []string{fmt.Sprintf("%s: read: %v", path, err)}
	}
	var cf composeFile
	if err := yaml.Unmarshal(data, &cf); err != nil {
		return []string{fmt.Sprintf("%s: parse: %v", path, err)}
	}
	var out []string
	internal := map[string]bool{}
	for netName, n := range cf.Networks {
		if n.Internal {
			internal[netName] = true
		}
	}
	// The proxy may be referenced by its service name (compose-provided DNS)
	// or by a static ipv4_address (pinned-DNS deployments); either is a valid
	// proxy target for the sandboxed services.
	proxyAddrs := map[string]bool{proxyService: true}
	if proxy, ok := cf.Services[proxyService]; ok {
		for _, ref := range networkRefs(proxy.Networks) {
			if ref.ip != "" {
				proxyAddrs[ref.ip] = true
			}
		}
	}
	for name, svc := range cf.Services {
		where := fmt.Sprintf("%s: service %q", path, name)
		// Every service, proxy included, must be resource-bounded: an
		// unbounded agent can starve the host without any network route.
		if !limitSet(svc.MemLimit) {
			out = append(out, where+": mem_limit is required so a runaway agent cannot starve the host")
		}
		if svc.PidsLimit <= 0 {
			out = append(out, where+": pids_limit is required so a fork-bombing agent cannot exhaust the host")
		}
		// Images must be immutable. References through an environment
		// variable (ARTEX_IMAGE) are the operator's runtime responsibility:
		// they must resolve to a digest-pinned reference before boot.
		if !strings.Contains(svc.Image, "@sha256:") && !strings.Contains(svc.Image, "${") {
			out = append(out, where+": image must be pinned by digest (@sha256:...); a mutable tag can swap the sandbox's enforcement point")
		}
		if name == proxyService {
			// even the proxy: publishing 3128 to the host turns the allowlist
			// relay into a LAN-reachable open proxy for the allowlisted set
			if len(svc.Ports) > 0 {
				out = append(out, where+": publishing a port exposes the proxy/agent to the host network; use exec/port-forward during review")
			}
			continue // the proxy is the one service meant to have an egress route
		}
		if len(svc.Ports) > 0 {
			out = append(out, where+": publishing a port exposes the untrusted agent to the host network; the sandbox has no published ports")
		}
		onInternal := false
		for _, netName := range networkNames(svc.Networks) {
			if internal[netName] {
				onInternal = true
			}
		}
		if !onInternal {
			out = append(out, where+": not attached to an internal network; it has an unguarded route out")
		}
		// DNS must be pinned to loopback on every sandboxed service. A real
		// resolver here is an exfiltration channel that bypasses the proxy
		// entirely (TXT records, DNS-over-HTTPS bootstrap, etc.).
		loopbackOnly := len(svc.DNS) > 0
		for _, d := range svc.DNS {
			if d != "127.0.0.1" && d != "::1" {
				loopbackOnly = false
			}
		}
		if !loopbackOnly {
			out = append(out, where+": dns must be pinned to loopback (127.0.0.1); a live resolver is a proxy bypass")
		}
		if svc.Labels["sandbox.egress"] == "none" {
			continue
		}
		for key := range svc.Environment {
			if reCredentialEnv.MatchString(key) {
				out = append(out, where+": environment key "+key+" looks like a credential; secrets must not reach the untrusted agent (ADR-0001 credential gate)")
			}
		}
		for _, key := range []string{"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"} {
			proxy, ok := svc.Environment[key]
			if !ok {
				if key == "HTTP_PROXY" {
					out = append(out, where+": HTTP_PROXY must route through the "+proxyService+" service or its static address")
				}
				continue
			}
			if proxy != "" && !proxyTargets(proxy, proxyAddrs) {
				out = append(out, where+": "+key+" must route through the "+proxyService+" service or its static address")
			}
		}
		if svc.Environment["NO_PROXY"] != "" || svc.Environment["no_proxy"] != "" {
			out = append(out, where+": NO_PROXY must be empty inside the sandbox")
		}
	}
	return out
}

// limitSet reports whether a compose mem_limit-style value is present and
// not zero (compose accepts strings like "512m" and bare numbers).
func limitSet(v any) bool {
	switch t := v.(type) {
	case nil:
		return false
	case string:
		return t != "" && t != "0"
	case int:
		return t > 0
	case float64:
		return t > 0
	}
	return true
}

// proxyTargets reports whether the HTTP_PROXY URL's host is one of the
// accepted proxy identifiers (service name or static address).
func proxyTargets(proxyURL string, targets map[string]bool) bool {
	rest := strings.TrimPrefix(proxyURL, "http://")
	rest = strings.TrimPrefix(rest, "https://")
	host := rest
	if i := strings.IndexAny(rest, ":/"); i >= 0 {
		host = rest[:i]
	}
	return targets[host]
}
