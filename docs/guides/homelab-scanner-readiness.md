# Homelab scanner readiness

ARTEX's separate purpose is to assess explicitly authorized targets. The
homelab assessment app remains `apps/security`; it owns target contracts,
stages, and normalized findings and must not depend on ARTEX. ARTEX is not
currently approved for live homelab use. The accepted boundary is in
[ADR-0001](../adr/0001-artex-homelab-safety-boundary.md); technical findings
and evidence are in the [source security review](../../SECURITY_REVIEW.md).

## Required gates

Do not connect ARTEX to a real homelab target until every gate is implemented
and independently reviewed.

**Base status (2026-11-29, BaaRai v0.7.0 re-base):** the base implements
substantial parts of gates 1-3 in-tree (`guard`/`intercept` fail-closed
rule gate, target gate with address pins, environment allowlist scrub at
executor identity, `os.Root` file confinement, uid/gid 10001 executor on
Linux), but its strict modes default off or remain operator policy, and the
new baseline has not passed an independent review. Each gate below notes its
current state; "implemented" never means "reviewed".

1. **Target scope:** require an explicit exact target set for every run; reject
   destinations outside it at the tool execution boundary. Prompts and UI
   warnings are not enforcement. *(Partially implemented: the target gate
   approves per-call targets with dial-time re-checks and now defaults on for
   operator-created runs (explicit `target_gate: false` opts out); there is no
   named target-set artifact. See ADR-0003.)*
2. **Network isolation:** deny egress by default outside the authorized target
   set, including for shell, MCP, browser, custom tools, redirects, DNS changes,
   and child processes. Enforce this outside ARTEX's own process. *(Partially
   implemented: `egress-guard` now defaults to enforce (fail-closed setup,
   gateway INPUT filter on) and remains IPv4-only with mutable compose image
   tags. The dropped Squid sandbox also pinned enforcement images by digest;
   see ADR-0002's addendum.)*
3. **Credential isolation:** run as non-root with no host or Docker socket
   mounts. Prevent agent tools and child processes from reading database,
   provider, or operator credentials. Do not provide homelab secrets to ARTEX.
   *(Mostly implemented on the base's Linux container path: env rebuilt from
   a fixed allowlist at executor identity — including MCP stdio servers —
   `os.Root` file tools, unprivileged executor uid. Unverified claims and the
   non-unix env fallback still need review.)*
4. **Run controls:** enforce operator-specified duration, request/rate and
   resource ceilings; provide a tested emergency stop and disposable-target
   recovery procedure. *(Open: the base has token/turn budgets; per-service
   `mem_limit`/`pids_limit` discipline from the sandbox has no equivalent
   default.)*
5. **Artifact trust:** pin source and all build inputs, build reproducibly from
   reviewed source, attest/sign the output, and verify provenance before use.
   Remove live downloads and mutable dependency/runtime inputs from the trusted
   build path. *(Improved: Playwright is pinned in the Dockerfile and the base
   builds from checkout; image provenance and compose tag mutability remain
   open.)*
6. **Evidence and audit:** record the authorized scope, tool actions, versions,
   and findings with secret redaction. Findings remain proposals; ARTEX does
   not apply remediation. *(Implemented in-tree: `traffic` capture, HAR
   evidence, `evidence` store, intercept decision audit. Redaction review
   outstanding.)*
7. **Validation:** run dependency and secret scans plus regression tests, then
   test the enforcement boundary against controlled out-of-scope destinations
   and process-secret canaries in disposable environments. *(Partially done:
   the base's `guard`/`intercept`/`egress` tests pass locally; boundary
   canary runs against the new base have not been performed.)*

## Safe work before the gates pass

- Static source review and dependency/secret maintenance.
- Regression tests with synthetic targets and dummy secrets.
- Design and prototype isolation controls without homelab credentials or
  network access.

Do not run the installer, container, browser agent, or a build artifact against
the live homelab while any gate remains open. A clean vulnerability database
scan does not make an autonomous scanner safe to operate.
