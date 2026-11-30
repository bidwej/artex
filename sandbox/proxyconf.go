package sandbox

import (
	"fmt"
	"strings"
)

// SquidConf renders a complete Squid config enforcing this allowlist: the
// proxy listens on Bind (the internal sandbox-network address only), allows
// CONNECT only to the listed destinations, and denies everything else. The
// output is deterministic for a given Config so the rendered config can be
// diffed and reviewed.
func (c *Config) SquidConf() string {
	var b strings.Builder
	bind := c.Bind
	if bind == "" {
		bind = "127.0.0.1" // fail closed: Load requires Bind, this only guards zero-value misuse
	}
	fmt.Fprintf(&b, `# Generated from config/egress.yaml by sandbox.SquidConf — do not edit.
# ARTEX egress boundary (ADR-0002): this proxy is the only off-network route.
# Bound to the internal sandbox address only: a listener on the egress-side
# interface would be an open relay for anything that network carries.
http_port %s:3128
dns_v4_first on
acl localhost src 127.0.0.1/32
acl to_localhost dst 127.0.0.0/8
http_access deny to_localhost
`, bind)
	for _, r := range c.Allow {
		// Mirror the Go domain-boundary semantics (sandbox/egress.go) in POSIX
		// ERE: one ACL line matches the exact hostname, one matches any
		// parent-boundary suffix, so look-alike prefixes (notexample.com)
		// never match. Squid does not support (?:…), so use plain groups; the
		// common anchored-prefix idiom (^|\.) becomes (\.)? which is exactly
		// equivalent for a suffix-anchored pattern.
		pat := r.Pattern
		pat = strings.TrimPrefix(pat, `^`)
		pat = strings.TrimPrefix(pat, `\A`)
		pat = strings.TrimSuffix(pat, `$`)
		pat = strings.TrimSuffix(pat, `\z`)
		pat = strings.ReplaceAll(pat, `(^|\.)`, `(\.)?`)
		fmt.Fprintf(&b, "acl egress_allow dstdom_regex -i ^(%s)$ # %s exact\n", pat, r.Name)
		fmt.Fprintf(&b, "acl egress_allow dstdom_regex -i \\.(%s)$ # %s subdomain\n", pat, r.Name)
	}
	b.WriteString(`acl Safe_ports port 80 443
acl SSL_ports port 443
acl CONNECT method CONNECT
http_access deny CONNECT !SSL_ports
http_access deny !Safe_ports
http_access allow egress_allow
http_access deny all
`)
	return b.String()
}
