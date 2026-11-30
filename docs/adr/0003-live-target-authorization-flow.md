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

## Addendum 2026-11-29: the BaaRai base implements the enforcement core

The re-base onto BaaRai v0.7.0 (see ADR-0002's addendum) changes what
remains to be built. The base's target gate already implements, in-tree and
code-verified: per-target human approval before a tool call may reach a new
destination (`intercept.CheckTargets`/`RequestTargets`), approvals that pin
the resolved addresses and are re-checked at dial time (the PinnedDialer,
max 3 passes — DNS-rebind resistant), approval timeouts that default to
deny, and a full audit trail of decisions. That maps onto decisions 1
(named target set), 2 (human authorization), and 4 (kill path via task stop
plus gate blocks) of the proposal.

What the base does **not** provide, and this ADR still owns if it is ever
Accepted:

1. **Expiring authorizations.** Pins persist until revoked; the 4-hour
   expiry and the target-set hash binding of decision 2 are policy the
   operator must enforce manually or a future change must add.
2. **Named target sets as config.** The gate approves targets one call at a
   time; there is no `config/targets/<run>.yaml` artifact that bounds a run
   up front.
3. **Default posture.** The base shipped the target gate off by default per
   session and the egress guard in monitor mode; the strict defaults this
   ADR assumes are hardening work, not base behavior. This fork's
   `hardening/target-gate-default-on` branch closes the first half: new
   operator-created tasks and conversations (POST /api/tasks, POST
   /api/conversations) default to the gate on, with an explicit
   `target_gate: false` as the opt-out; schema defaults follow. The
   egress-guard monitor default is addressed separately.

Status remains **Proposed** and ADR-0001's gates remain closed: the homelab
boundary does not move because the enforcement mechanism changed.
