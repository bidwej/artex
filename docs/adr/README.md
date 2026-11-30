# Architecture decision records

ARTEX uses numbered ADRs with lowercase kebab-case filenames. Accepted ADRs
record decisions; the source review and readiness guide track implementation
status and remaining evidence.

| ADR | Status | Decision |
| --- | --- | --- |
| [ADR-0001](0001-artex-homelab-safety-boundary.md) | Accepted; runtime gate remains open | Keep ARTEX separate and block homelab use until isolation and provenance gates pass |
| [ADR-0002](0002-egress-sandbox.md) | Accepted | Enforce deny-by-default egress outside the agent via an allowlisting proxy and config-driven allowlist, guarded in the test suite |
| [ADR-0003](0003-live-target-authorization-flow.md) | Proposed | Draft the live-target authorization flow (named targets, short-lived authorization, bounds, kill path, independent review); no live use until Accepted |
