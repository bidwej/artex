# ADR-0002: Enforced egress sandbox with a config-driven allowlist

**Status:** Accepted (sandbox layer implemented; gate evidence below)
**Date:** 2026-11-29

## Context

ADR-0001 requires, before any homelab use, "deny-by-default network egress
enforced outside the agent". ARTEX's own intercept rules, proxy settings, and
prompt-level restrictions are not enforcement: the agent process is untrusted
and can fork, re-resolve, or re-encode its way around anything it controls.
Config-only restrictions are a request, not a guard.

## Decision

1. **Enforce at the network boundary, not in the agent.** The sandboxed
   deployment (`docker-compose.sandbox.yml`) puts ARTEX and PostgreSQL on an
   `internal: true` network whose only route off it is an egress-proxy
   (Squid) service. ARTEX receives the proxy address only via `HTTP_PROXY` /
   `HTTPS_PROXY`; `NO_PROXY` is forced empty. Nothing in the agent runtime can
   grant a second route.
2. **One allowlist, one code path.** The only network authority is
   `config/egress.yaml`: a named list of suffix-anchored hostname regexes,
   deny-by-default. `sandbox.Load` validates it strictly (no URLs, no
   path/port/userinfo characters, no empty matches, no duplicate names, max
   100 rules); `sandbox.SquidConf` renders the proxy ACL from the same
   compiled rules, so the Go matcher and the proxy cannot disagree.
   Matching is domain-boundary aware: `example\.com$` allows `example.com`
   and `api.example.com` and denies `notexample.com`, `evil-example.com`,
   and `example.com.evil.org`. IP literals match only exact rules.
3. **Guards run in the test suite, not only at deploy time.**
   `go test ./sandbox/` statically parses every runtime compose file in the
   repo and fails on `network_mode: host`, `pid: host`, `privileged: true`,
   or a mounted runtime socket; it additionally verifies the sandbox
   topology (every non-proxy service on an internal network and routed
   through the proxy, with an explicit `sandbox.egress: none` label as the
   only opt-out, used by PostgreSQL). `cmd/sandboxcheck` is the
   operator-facing preflight that runs the same checks before boot.
   A live runtime guard (`TestRuntimeEgress`, build tag `guard`, opt-in via
   `ARTEX_RUNTIME_GUARD=1`) stands the topology up in Podman — internal
   network, rendered Squid ACL, throwaway client — and verifies end to end
   that direct egress has no route, DNS is pinned so no name-resolution
   exfiltration path exists, the proxy serves an allowlisted host, denies a
   non-allowlisted one, and refuses proxy self-reach. Verified
   2026-11-29/30 on the Windows/Podman host: all probes held.
4. **Fail closed everywhere.** An empty or missing allowlist denies
   everything. A missing `config/egress.yaml` fails `sandboxcheck` loudly
   (with a note that the proxy would deny all) rather than silently
   continuing.
5. **`docker-compose.bench.yml` is excluded by name**, with its reason
   recorded next to the exclusion: it is a local benchmark harness, not a
   runtime deployment path, and routing benchmark traffic through a
   filtering proxy would skew results. It must never carry homelab targets
   or credentials.

## Consequences

- The agent cannot reach a destination that is not in `config/egress.yaml`,
  even if every in-runtime control fails, because there is no network path.
- A sandbox slip (host networking, privilege, socket mount, missing proxy
  route) breaks `go test ./sandbox/` at the moment the file is edited —
  before any container boots.
- DNS itself is pinned, not just proxied: sandboxed services use static IPs
  and `dns: 127.0.0.1`, so there is no resolver inside the sandbox at all
  and no DNS-exfiltration path around the proxy. The proxy resolves
  destination names on the egress side, only for ACL-matched requests. The
  static guard fails any sandboxed service whose DNS is not pinned; the
  runtime guard verifies a pinned client cannot resolve a name even with
  the proxy bypassed.
- This satisfies the network-egress gate of ADR-0001 for the sandboxed
  deployment path; the provenance, credential-handling, and live-target
  gates there remain open and unchanged. ARTEX is still not approved to
  scan the bidwej homelab.
