package sandbox

import (
	"fmt"
	"strings"
)

// SquidConf renders a complete Squid config enforcing this allowlist: the
// proxy listens on 3128, allows CONNECT only to the listed destinations, and
// denies everything else. The output is deterministic for a given Config so
// the rendered config can be diffed and reviewed.
func (c *Config) SquidConf() string {
	var b strings.Builder
	b.WriteString(`# Generated from config/egress.yaml by sandbox.SquidConf — do not edit.
# ARTEX egress boundary (ADR-0002): this proxy is the only off-network route.
http_port 3128
dns_v4_first on
acl localhost src 127.0.0.1/32
acl to_localhost dst 127.0.0.0/8
http_access deny to_localhost
`)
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
		fmt.Fprintf(&b, "acl egress_allow dstdomain_regex -i ^(%s)$ # %s exact\n", pat, r.Name)
		fmt.Fprintf(&b, "acl egress_allow dstdomain_regex -i \\.(%s)$ # %s subdomain\n", pat, r.Name)
	}
	b.WriteString(`acl SSL_ports port 443
acl CONNECT method CONNECT
http_access deny CONNECT !SSL_ports
http_access allow egress_allow
http_access deny all
`)
	return b.String()
}
