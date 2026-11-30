# ADR-0003: Live-target authorization flow

**Status:** Proposed (draft only — no live-target use is permitted until this
ADR is Accepted by the owner *and* the enforcement boundary has passed
independent review; ADR-0001's gates remain closed)
**Date:** 2026-11-29

## Context

ADR-0001 states ARTEX is not approved to scan the bidwej homelab and that any
future live-target support requires: an accepted ADR, a named explicit target
set, short-lived authorization, strict rate/time/resource bounds, a kill
path, and independent review of the enforcement boundary. ADR-0002 delivered
the network half of the enforcement boundary (egress sandbox, allowlist,
guards). The authorization and process half does not exist yet, and nothing
in this document opens it; it records the design so review can happen without
reverse-engineering intent.

## Decision (proposed)

A live-target run is authorized only when all of the following hold, and each
is checked by code or by a named human, not by convention:

1. **Named target set in config.** A run points at
   `config/targets/<run-name>.yaml` listing explicit IPs/hostnames. Wildcard
   targets, CIDR ranges wider than a single /32 or /128, and "the homelab" as
   a target are rejected at load. The set is diffed against the egress
   allowlist; every target must already be allowlisted by name — the target
   config cannot widen the network authority.
2. **Short-lived authorization.** Each run carries an authorization file
   (`config/authorization/<id>.yaml`) with: the run name, the exact target-set
   hash, an expiry timestamp (max 4 hours), and the approving identity.
   `sandbox`-adjacent loader code (to be written if this ADR is accepted)
   refuses an expired or mismatched authorization, and the operator-facing
   command refuses to start a run without one. Authorizations are gitignored
   except a redacted log line appended to the run record.
3. **Rate/time/resource bounds are sandbox-enforced.** The sandbox compose
   already caps `mem_limit`/`pids_limit` per service; a live run additionally
   sets a wall-clock deadline on the compose invocation and a per-target
   request-rate limiter enforced in the proxy layer (Squid `delay_pools`),
   so the agent process cannot lift its own limits.
4. **Kill path.** `podman compose -f docker-compose.sandbox.yml down` (or the
   equivalent stop verb) tears the whole sandbox down in one command from any
   shell; the guard tests keep proving no second network path survives the
   proxy going away. A documented operator runbook entry states who may pull
   the kill switch and that pulling it is always safe.
5. **No homelab credentials cross the boundary.** The sandbox continues to
   receive no homelab vault, SSH keys, or provider keys; live targets are
   limited to what an unauthenticated scanner could reach, or to credentials
   minted *for the run* and destroyed with it. This mirrors the standing
   AGENTS.md rule.
6. **Independent review before first use.** Before the first live run, a
   reviewer who did not write the sandbox or this flow reviews: the egress
   guard tests, the authorization loader, and a dry-run capture of the
   planned run. The review is recorded (date, reviewer, verdict) in this ADR.

## Consequences

- Until Accepted, none of the loader code is written and ARTEX stays
  local/synthetic-only; the Proposed status is itself the guard.
- If accepted, live runs become reproducible: target set, authorization,
  limits, and review record are all artifacts, not memory.
- The homelab remains out of scope unless a future ADR names it explicitly
  and the owner accepts that risk in writing.
