# ADR-0002: Enforced egress sandbox with a config-driven allowlist

**Status:** Historical; superseded 2026-11-29 by the BaaRai v0.7.0 re-base.
The standalone Squid deployment was dropped; the base's in-tree enforcement
(`guard`/`intercept` tool-call gate and target gate, `traffic` capture,
`egress`/`egress-guard` network egress) became the deployment baseline. A
separate per-task worker and egress-proxy sandbox was later added; see
[`docs/SANDBOX.md`](../SANDBOX.md). This ADR remains the history of the earlier
standalone design and its rigor goals.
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

## Amendment 2026-11-30: second audit hardening

A follow-up audit found and closed four residual holes; all are in the
same fail-in-`go test` style and were re-verified live the same day:

1. **Proxy listener scope.** Squid bound `0.0.0.0:3128`, so its
   egress-side interface was a relay for anything that network carries.
   `config/egress.yaml` now carries a required `bind` (a specific IP —
   wildcards and hostnames are rejected at load), and `SquidConf` renders
   `http_port <bind>:3128`. Fail closed: an unset bind binds loopback, so
   a misconfiguration breaks loudly instead of opening a relay.
2. **Destination port scope.** The ACLs restricted `CONNECT` to 443 but
   plain proxied GETs could target any port of an allowlisted host. A
   `Safe_ports` ACL (80, 443) now denies everything else.
3. **New static guard checks.** `CheckCompose` rejects `cap_add` of
   `NET_ADMIN`/`NET_RAW`/`SYS_ADMIN` (any one can rewrite the sandboxed
   namespace); `CheckSandboxCompose` rejects any published `ports:` —
   publishing the proxy would turn it into a host-reachable open proxy
   for the allowlisted set, publishing the agent exposes the untrusted
   process — and now validates `ALL_PROXY`/`all_proxy` (and the lowercase
   proxy vars) alongside `HTTP_PROXY`.
4. **Image immutability.** The Squid and Postgres images were mutable
   tags (Squid's even a `_beta`). Both are now pinned by digest in
   `docker-compose.sandbox.yml`; a re-push of the tag can no longer swap
   the enforcement point. Base-image provenance review remains an open
   ADR-0001 gate.

Live runtime guard (`ARTEX_RUNTIME_GUARD=1 go test -tags guard ./sandbox/`)
re-run 2026-11-30 after these changes: direct egress blocked, DNS pinned,
allowlist enforced, proxy self-reach blocked.

## Amendment 2026-11-30 (second): credentials, resources, immutability

The remaining residuals from the audit were closed the same day:

1. **No credential crosses into the agent.** Postgres now trusts its
   single client on the isolated internal network
   (`POSTGRES_HOST_AUTH_METHOD=trust`, sandbox-scoped), so the DSN carries
   no password and `POSTGRES_PASSWORD` is gone from the compose file. The
   sandbox guard rejects any environment variable on a sandboxed service
   whose name looks like a credential (`*_KEY`, `*_TOKEN`, `*_SECRET`,
   `*_PASSWORD`) — a rotated-in key cannot ride along unnoticed. An LLM
   endpoint is reached only through the allowlisted proxy; provider keys
   never enter the sandbox.
2. **Resource bounds.** Every sandbox service now carries `mem_limit` and
   `pids_limit`, and the guard requires both: the boundary had no answer
   to a runaway or fork-bombing agent starving the host.
3. **Skill integrity.** The `./skills` mount is read-only; the agent can
   no longer rewrite its own skill definitions.
4. **Immutable enforcement points, enforced.** Beyond pinning the two
   infrastructure images by digest, the guard now rejects any sandbox
   compose image without a `@sha256:` digest (references through
   `ARTEX_IMAGE` are the operator's documented runtime responsibility and
   must resolve to a digest before boot).

## Amendment 2026-11-29: provenance review and continuous guard

1. **Image integrity, measured.** Both pinned digests were re-resolved
   against `registry-1.docker.io` and return HTTP 200, so the enforcement
   points are content-addressed and tamper-evident: `ubuntu/squid@sha256:72
   3891b5…` and `postgres@sha256:9d9e487c…`. Neither equals the tag head
   today (`ubuntu/squid:latest`/`edge` is `6a097f68…`, `postgres:16-alpine`
   is `f2f98726…`) — expected, the pins hold older immutable snapshots.
2. **Trust, honestly open.** No signature verifier (cosign/notation) is
   installed and Docker Hub exposes no per-tag signature data for these
   repos, so digest pinning proves *integrity*, not *provenance*: who built
   the base layers and the ARTEX source-to-image build remains an open
   ADR-0001 gate. Until it closes, treat both base images as reviewed-code
   candidates, not trusted artifacts.
3. **The runtime guard is now scheduled, not just opt-in.** The
   cross-platform `cmd/guardtask` (`go run ./cmd/guardtask install`)
   registers a daily 06:17 run — schtasks on Windows, the user's crontab on
   Linux/macOS — and smoke-tests the guard once at install time.
   Continuous assurance no longer depends on someone remembering the
   opt-in flag.

## Addendum 2026-11-29: superseded by the BaaRai v0.7.0 re-base

The fork was re-based from the archived v0.3.15 line onto
[BaaRai/ARTEX](https://github.com/BaaRai/ARTEX) v0.7.0 (checkout `16d3a3f`,
verified by build and the base's own `guard`/`intercept`/`egress` tests).
The Squid sandbox (`docker-compose.sandbox.yml`, `config/egress.yaml`,
`cmd/sandboxcheck`, the runtime guard task) was removed rather than ported:
the base already enforces at layers the sandbox never reached — a fail-closed
PreToolUse rule gate on Bash/WebFetch/shell/file/MCP tools, a target gate
with human-approved address pins re-checked at dial time, in-tree traffic
capture, and a DNS-driven egress allowlist (`egress-guard/`).

Residual gaps the successor must close before it counts as fully replacing
this sandbox (tracked as hardening work, not yet done):

1. ~~`egress-guard` defaults to **monitor** mode~~ — closed by this fork's
   `hardening/egress-guard-enforce`: enforce is the default (compose overlay
   and entrypoint agree), setup is fail-closed, and the gateway bypass is
   closed by a default-on host INPUT filter. The IPv6 gap remains documented
   (IPv4-only network; `ARTEX_SUBNET6` required if IPv6 is enabled).
2. The sandbox pinned every enforcement-point image by digest and rejected
   unpinned ones in `go test`; the base's compose files use mutable tags.
3. The sandbox's per-service `mem_limit`/`pids_limit` guard has no direct
   equivalent in the base's default deployment.
4. The sandbox denied *egress to non-allowlisted destinations*; the base's
   target gate governs *targets the agent names in tool calls*. Exfiltration
   through an allowed destination (e.g. an allowlisted LLM endpoint) remains
   admitted by both designs.

Items 1-3 are configuration/build hardening; item 4 is a shared, documented
residual that only a separate content-filtering layer would close.
