package sandbox

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeEgress(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "egress.yaml")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

const goodEgress = `
version: 1
bind: 10.89.10.2
allow:
  - name: example
    pattern: '(^|\.)example\.com$'
`

func TestLoadAndMatchAllowedHost(t *testing.T) {
	cfg, err := Load(writeEgress(t, goodEgress))
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	for _, host := range []string{"example.com", "api.example.com", "EXAMPLE.COM."} {
		if !cfg.Allowed(host) {
			t.Errorf("expected %q allowed", host)
		}
	}
}

func TestDenyByDefault(t *testing.T) {
	cfg, err := Load(writeEgress(t, "version: 1\nbind: 10.89.10.2\nallow: []\n"))
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if cfg.Allowed("example.com") || cfg.Allowed("anything.example.org") {
		t.Fatal("empty allowlist must deny everything")
	}
}

func TestSuffixEvasionRejected(t *testing.T) {
	cfg, err := Load(writeEgress(t, goodEgress))
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	for _, host := range []string{
		"notexample.com", "evil-example.com", "example.com.evil.org",
		"exampleXcom", "pexample.com",
	} {
		if cfg.Allowed(host) {
			t.Errorf("evasion host %q must be denied", host)
		}
	}
}

func TestLoadRejectsWeakRules(t *testing.T) {
	cases := map[string]string{
		"unanchored":      "version: 1\nallow:\n  - name: bad\n    pattern: 'example\\.com'\n",
		"url-not-host":    "version: 1\nallow:\n  - name: bad\n    pattern: '^https://example\\.com$'\n",
		"port-and-path":   "version: 1\nallow:\n  - name: bad\n    pattern: '^example\\.com:8080/x$'\n",
		"empty-match":     "version: 1\nallow:\n  - name: bad\n    pattern: '^()*$'\n",
		"unknown-field":   "version: 1\nallow:\n  - name: bad\n    pattern: '^example\\.com$'\n    extra: true\n",
		"wrong-version":   "version: 2\nallow: []\n",
		"duplicate-names": "version: 1\nallow:\n  - name: a\n    pattern: '^a\\.com$'\n  - name: a\n    pattern: '^b\\.com$'\n",
		"empty-pattern":   "version: 1\nallow:\n  - name: bad\n    pattern: ''\n",
		"missing-bind":    "version: 1\nallow: []\n",
		"wildcard-bind":   "version: 1\nbind: 0.0.0.0\nallow: []\n",
		"hostname-bind":   "version: 1\nbind: proxy.local\nallow: []\n",
	}
	for label, body := range cases {
		if _, err := Load(writeEgress(t, body)); err == nil {
			t.Errorf("%s: load must fail", label)
		}
	}
}

func TestIPLiteralOnlyByExactRule(t *testing.T) {
	body := "version: 1\nbind: 10.89.10.2\nallow:\n  - name: pinned\n    pattern: '^203\\.0\\.113\\.7$'\n"
	cfg, err := Load(writeEgress(t, body))
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if !cfg.Allowed("203.0.113.7") {
		t.Error("exact IP rule must match its literal")
	}
	if cfg.Allowed("203.0.113.8") || cfg.Allowed("10.0.0.1") {
		t.Error("other IPs must be denied")
	}
}

func TestSquidConfDenyAllAndIncludeRules(t *testing.T) {
	cfg, err := Load(writeEgress(t, goodEgress))
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	conf := cfg.SquidConf()
	for _, want := range []string{
		"http_port 10.89.10.2:3128",
		"acl Safe_ports port 80 443",
		"http_access deny !Safe_ports",
		"acl egress_allow dstdom_regex -i ^((\\.)?example\\.com)$ # example exact",
		"acl egress_allow dstdom_regex -i \\.((\\.)?example\\.com)$ # example subdomain",
		"http_access allow egress_allow",
		"http_access deny all",
		"http_access deny to_localhost",
		"http_access deny CONNECT !SSL_ports",
	} {
		if !strings.Contains(conf, want) {
			t.Errorf("squid conf missing %q", want)
		}
	}
	// Deny-all must be the final http_access decision.
	if strings.LastIndex(conf, "http_access deny all") < strings.LastIndex(conf, "http_access allow egress_allow") {
		t.Error("deny-all must follow the allow rule")
	}
}
