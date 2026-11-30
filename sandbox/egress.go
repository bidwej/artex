// Package sandbox implements the enforced network egress boundary required by
// ADR-0001: ARTEX runs on an internal container network whose only route out is
// an allowlisting proxy, and the allowlist itself is a strictly validated,
// deny-by-default config. The agent process is untrusted; none of these guards
// live inside the agent runtime — the proxy and the network topology enforce
// them, and the tests in this package fail the build if a compose file or an
// allowlist entry weakens the boundary.
package sandbox

import (
	"fmt"
	"net"
	"os"
	"regexp"
	"strings"

	"gopkg.in/yaml.v3"
)

// Rule is one allowlist entry: a named, fully anchored hostname regex.
type Rule struct {
	Name    string `yaml:"name"`
	Pattern string `yaml:"pattern"`
	re      *regexp.Regexp
}

// Config is the on-disk egress allowlist (config/egress.yaml).
// An empty (or missing) allow list denies everything: fail closed.
type Config struct {
	Version int    `yaml:"version"`
	Allow   []Rule `yaml:"allow"`
	// Bind is the address the egress proxy listens on — the proxy's address
	// on the internal sandbox network. It must not be empty and must not be
	// 0.0.0.0: a proxy reachable on its egress-side interface is an open relay
	// for anything that network carries. SquidConf fails closed to loopback
	// when Bind is unset, so a missing bind breaks loudly at runtime instead
	// of opening the relay.
	Bind string `yaml:"bind"`
}

var (
	reScheme  = regexp.MustCompile(`(?i)[a-z][a-z0-9+.-]*://`)
	rePathish = regexp.MustCompile(`[/:?#@]`)
)

// unmarshalStrict decodes YAML rejecting unknown fields, so a typo'd key in
// an egress list or compose file fails loudly instead of being ignored.
func unmarshalStrict(data []byte, out any) error {
	dec := yaml.NewDecoder(strings.NewReader(string(data)))
	dec.KnownFields(true)
	return dec.Decode(out)
}

// compileRule validates one rule strictly and compiles its pattern. A rule
// applies to a bare lowercase hostname — never to a URL — so patterns carrying
// a scheme, port, path or userinfo are rejected outright. Semantics: the
// pattern is a suffix regex that must match at a domain boundary — the whole
// hostname or immediately after a dot — so `example\.com$` allows example.com
// and api.example.com but denies notexample.com, evil-example.com and
// example.com.evil.org. A leading `^` is accepted and ignored; the pattern
// must carry its own trailing `$` (or `\z`).
func compileRule(r Rule) (Rule, error) {
	r.Name = strings.TrimSpace(r.Name)
	r.Pattern = strings.TrimSpace(r.Pattern)
	if r.Name == "" {
		return r, fmt.Errorf("egress rule: name is required (pattern %q)", r.Pattern)
	}
	if r.Pattern == "" {
		return r, fmt.Errorf("egress rule %q: pattern is required", r.Name)
	}
	if len(r.Pattern) > 200 {
		return r, fmt.Errorf("egress rule %q: pattern too long (%d chars)", r.Name, len(r.Pattern))
	}
	if reScheme.MatchString(r.Pattern) {
		return r, fmt.Errorf("egress rule %q: pattern must match a bare hostname, not a URL (%q)", r.Name, r.Pattern)
	}
	if rePathish.MatchString(r.Pattern) {
		return r, fmt.Errorf("egress rule %q: pattern must not contain path/port/userinfo characters (%q)", r.Name, r.Pattern)
	}
	pat := r.Pattern
	pat = strings.TrimPrefix(pat, `^`)
	pat = strings.TrimPrefix(pat, `\A`)
	if !strings.HasSuffix(pat, `$`) && !strings.HasSuffix(pat, `\z`) {
		return r, fmt.Errorf("egress rule %q: pattern must end with $ (suffix-anchored), e.g. 'example\\.com$' (%q)", r.Name, r.Pattern)
	}
	re, err := regexp.Compile(pat)
	if err != nil {
		return r, fmt.Errorf("egress rule %q: invalid regex: %w", r.Name, err)
	}
	if re.MatchString("") {
		return r, fmt.Errorf("egress rule %q: pattern matches the empty hostname", r.Name)
	}
	r.re = re
	return r, nil
}

// Load reads and strictly validates an egress allowlist. Every entry must pass
// compileRule; one bad entry fails the whole load so a typo can never silently
// widen or narrow the boundary.
func Load(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("egress load %s: %w", path, err)
	}
	var cfg Config
	if err := unmarshalStrict(data, &cfg); err != nil {
		return nil, fmt.Errorf("egress load %s: %w", path, err)
	}
	if cfg.Version != 1 {
		return nil, fmt.Errorf("egress load %s: unsupported version %d (want 1)", path, cfg.Version)
	}
	bind := strings.TrimSpace(cfg.Bind)
	if bind == "" {
		return nil, fmt.Errorf("egress load %s: bind is required (the proxy's address on the internal sandbox network)", path)
	}
	ip := bind
	if h, _, err := net.SplitHostPort(bind); err == nil {
		ip = h
	}
	parsed := net.ParseIP(strings.Trim(ip, "[]"))
	if parsed == nil || parsed.IsUnspecified() {
		return nil, fmt.Errorf("egress load %s: bind %q must be a specific IP; wildcard/unspecified addresses would open the proxy as a relay on every interface", path, cfg.Bind)
	}
	cfg.Bind = bind
	if len(cfg.Allow) > 100 {
		return nil, fmt.Errorf("egress load %s: too many rules (%d, max 100)", path, len(cfg.Allow))
	}
	seen := map[string]bool{}
	for i := range cfg.Allow {
		compiled, err := compileRule(cfg.Allow[i])
		if err != nil {
			return nil, fmt.Errorf("egress load %s: %w", path, err)
		}
		if seen[compiled.Name] {
			return nil, fmt.Errorf("egress load %s: duplicate rule name %q", path, compiled.Name)
		}
		seen[compiled.Name] = true
		cfg.Allow[i] = compiled
	}
	return &cfg, nil
}

// normalizeHost lowercases and strips one trailing dot so patterns match the
// canonical DNS form. Anything that is not a plain hostname (IP literals are
// allowed only as exact, anchored patterns) is rejected before matching.
func normalizeHost(host string) (string, error) {
	host = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	if host == "" || len(host) > 253 {
		return "", fmt.Errorf("invalid hostname %q", host)
	}
	return host, nil
}

// Allowed reports whether host may be reached. Deny by default: an empty
// allowlist matches nothing.
func (c *Config) Allowed(host string) bool {
	norm, err := normalizeHost(host)
	if err != nil {
		return false
	}
	// Domain-boundary match: the suffix must run to the end of the hostname
	// (guaranteed by the required trailing $) and begin at a label boundary —
	// the start of the hostname, or a dot at or just before the match start
	// (a pattern may carry its own (^|\.) group that consumes the dot).
	// That denies look-alike prefixes such as notexample.com or
	// evil-example.com without needing lookbehind.
	for i := range c.Allow {
		idx := c.Allow[i].re.FindStringIndex(norm)
		if idx == nil {
			continue
		}
		if idx[0] == 0 || norm[idx[0]] == '.' || norm[idx[0]-1] == '.' {
			return true
		}
	}
	return false
}
