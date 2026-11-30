# ADR-0001: ARTEX homelab safety boundary

**Status:** Accepted; ARTEX runtime is not approved for homelab scans  
**Date:** 2026-11-29

## Context

The bidwej homelab needs a security app that can assess explicitly selected
hosts and disposable boot guests. `apps/security` owns that assessment workflow
and must remain independent from this repository. ARTEX is a separate
autonomous penetration-testing platform with shell, custom command, browser,
HTTP, and MCP capabilities. Its current tool enforcement does not guarantee
that commands remain inside a task's intended target scope.

The fork also lacks a trusted release chain. The documented trojanized image
incident demonstrates that a clean-looking source checkout does not establish
the safety of an image or binary. A startup warning, loopback listener, MCP
transport, proxy setting, or prompt-level restriction is not a host-enforced
isolation control.

## Decision

1. Keep ARTEX in its own repository and runtime. `apps/security` must never
   vendor, import, install, build, launch, or discover ARTEX.
2. Do not run ARTEX against bidwej homelab, mount homelab data, expose
   homelab credentials, or pass Ansible Vault content to ARTEX. Until all
   gates below pass, permitted evaluation is limited to static source review
   and isolated disposable synthetic targets.
3. Any future homelab scanner integration must use an isolated, non-root
   per-run environment with no host mounts or Docker socket; deny-by-default
   network egress enforced outside the agent; explicit exact targets; scoped,
   short-lived authorization; bounded runtime, requests, and resources; and a
   tested stop/recovery path. The runner must not expose credentials through
   inherited process environments, child processes, or mounted files.
4. Require a reproducible build from reviewed source, pinned dependencies and
   build inputs, artifact provenance/signing, and independent review before
   accepting a runtime image or binary. Do not publish or consume unverified
   artifacts as trusted releases.
5. The scanner must produce attributable findings and retain auditable run
   scope. It must not apply remediations. `apps/security` remains responsible
   for homelab assessment contracts and normalized findings; infra remains
   responsible for machine changes and deployment.

## Consequences

- ARTEX is currently **not ready** for live homelab scanning. The open code and
  runtime blockers are tracked in [the source security review](../../SECURITY_REVIEW.md).
- Dependency scans and secret scans are necessary maintenance signals; a clean
  result does not satisfy runtime isolation or artifact provenance gates.
- Any change that claims to enable homelab scanning must update this ADR's
  status, provide evidence for every gate, and receive independent review.
- `apps/security` can continue its own bounded assessment work without any
  coupling to ARTEX or the infra repository's filesystem layout.
