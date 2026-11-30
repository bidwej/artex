# Homelab scanner readiness

ARTEX's separate purpose is to assess explicitly authorized targets. The
homelab assessment app remains `apps/security`; it owns target contracts,
stages, and normalized findings and must not depend on ARTEX. ARTEX is not
currently approved for live homelab use. The accepted boundary is in
[ADR-0001](../adr/0001-artex-homelab-safety-boundary.md); technical findings
and evidence are in the [source security review](../../SECURITY_REVIEW.md).

## Required gates

Do not connect ARTEX to a real homelab target until every gate is implemented
and independently reviewed:

1. **Target scope:** require an explicit exact target set for every run; reject
   destinations outside it at the tool execution boundary. Prompts and UI
   warnings are not enforcement.
2. **Network isolation:** deny egress by default outside the authorized target
   set, including for shell, MCP, browser, custom tools, redirects, DNS changes,
   and child processes. Enforce this outside ARTEX's own process.
3. **Credential isolation:** run as non-root with no host or Docker socket
   mounts. Prevent agent tools and child processes from reading database,
   provider, or operator credentials. Do not provide homelab secrets to ARTEX.
4. **Run controls:** enforce operator-specified duration, request/rate and
   resource ceilings; provide a tested emergency stop and disposable-target
   recovery procedure.
5. **Artifact trust:** pin source and all build inputs, build reproducibly from
   reviewed source, attest/sign the output, and verify provenance before use.
   Remove live downloads and mutable dependency/runtime inputs from the trusted
   build path.
6. **Evidence and audit:** record the authorized scope, tool actions, versions,
   and findings with secret redaction. Findings remain proposals; ARTEX does
   not apply remediation.
7. **Validation:** run dependency and secret scans plus regression tests, then
   test the enforcement boundary against controlled out-of-scope destinations
   and process-secret canaries in disposable environments.

## Safe work before the gates pass

- Static source review and dependency/secret maintenance.
- Regression tests with synthetic targets and dummy secrets.
- Design and prototype isolation controls without homelab credentials or
  network access.

Do not run the installer, container, browser agent, or a build artifact against
the live homelab while any gate remains open. A clean vulnerability database
scan does not make an autonomous scanner safe to operate.
