# ARTEX agent instructions

These rules apply to this standalone ARTEX fork. Read them before changing code,
workflows, configuration, or documentation.

## Purpose and safety boundary

- This repository is a separate high-risk scanner project. `apps/security` owns
  homelab assessment stages and may not import, discover, or depend on ARTEX.
- ARTEX is **not approved to scan bidwej homelab**. Do not run it against live
  homelab systems or connect it to homelab credentials. This fork is based on
  [BaaRai/ARTEX](https://github.com/BaaRai/ARTEX), whose tree ships in-tree
  enforcement (the `guard`/`intercept` tool-call gate and target gate,
  `traffic` capture, `egress-guard`); treat those controls as unreviewed for
  this fork's purposes — the re-based tree has not passed an independent
  review. This fork's hardening already flipped the strict defaults (target
  gate on for operator-created runs, closed judge on for unmatched gated
  calls, built-in deny rules self-restore on boot, egress-guard enforces by
  default); none of that waives ADR-0001's gates, which remain the authority
  on what is required before any live use.
- Do not read, locate, or depend on the homelab infra checkout or Ansible Vault.
- Never mount the Docker socket, host secrets, or the infra tree into the panel,
  worker, or agent tool processes. The separate trusted `artex-runner` is the
  only Docker-socket exception required to create disposable workers; keep it on
  its internal network, protect its token, and never expose it to workers.
- Keep testing local or on disposable synthetic targets. Any future live-target
  support requires an accepted ADR, a named explicit target set, short-lived
  authorization, strict rate/time/resource bounds, a kill path, and independent
  review of the enforcement boundary.
- Do not trust upstream or fork images, prebuilt binaries, installers, or update
  artifacts without verified provenance. Do not publish releases until the
  source-to-artifact build and signing process is independently reviewed.
- Treat ARTEX agent and tool processes as untrusted. Do not pass them provider
  keys, database credentials, homelab credentials, or other secrets through
  inherited environment, mounted files, or child processes.

## Change discipline

- Preserve existing behavior and tests unless a change is required for a
  documented decision. Remove only redundant code; wire intended dead code into
  its proper path rather than deleting it.
- Keep changes focused, consistent with the existing Go and TypeScript patterns,
  and documented when they alter security boundaries or operator behavior.
- Add or update regression tests for behavior changes. Never claim a scan, test,
  build, or runtime review passed unless it was run and its result was checked.
- Keep secrets out of the repository. Keep Betterleaks in the existing
  generated repository workflow; do not add a second scanner installer or invoke
  Betterleaks directly.
- Dependency updates must include the relevant lockfiles and must be checked
  with the repository's existing audit/test tools where available.

## Documentation layout

- Keep the root README as the project entry point and link to detailed docs.
- Use `docs/adr/NNNN-kebab-case-title.md` for numbered architecture decisions,
  `docs/guides/` for operator/developer procedures, and `docs/reference/` for
  stable feature and API descriptions. Each directory has a `README.md` index.
- Use lowercase kebab-case filenames. Update the relevant index and links when
  adding or moving a document. Do not duplicate the source security review.
