# ARTEX source security review

Decision and remediation order: [ADR-0001](docs/adr/0001-artex-homelab-safety-boundary.md)
and the [scanner readiness guide](docs/guides/homelab-scanner-readiness.md).

> **Re-base notice (2026-11-29).** The fork has been re-based from the
> archived v0.3.15 line to [BaaRai/ARTEX](https://github.com/BaaRai/ARTEX)
> v0.7.0 (checkout `16d3a3f`). **This review covers the old baseline only**;
> its findings below are retained as history and as a checklist for the new
> baseline, where the guard, environment-scrub, `os.Root`, and Playwright
> pinning findings are already fixed upstream. A fresh review of the BaaRai
> base (executor identity, egress-guard defaults, built-in rule integrity,
> listener/auth exposure) is outstanding before this document can certify
> anything about the current tree. Verified on the new base so far: it
> builds (`go build ./...`) and its `guard`, `intercept`, and `egress`
> package tests pass on go1.27.0 windows/amd64.

Reviewed 2026-11-29. This is a static source and dependency review of the
standalone `bidwej/artex` fork; it is not a deployment or runtime approval.

## Source and scope

- Repository: [`bidwej/artex`](https://github.com/bidwej/artex), forked from
  the public archival copy [`Hinln/ARTEX`](https://github.com/Hinln/ARTEX).
- Reviewed upstream-derived ARTEX source baseline: `972eb05`, based on
  archived v0.3.15 commit `e6ec56999175509551a1e43a3ee3b053d0941bd9`. The
  reviewed fork hardening is committed at `1290199`; this review does not
  certify a release.
- The original source project was withdrawn. The pinned archival commit gives
  a reproducible source reference, but does not establish maintainer identity,
  release provenance, or safe binaries.
- No ARTEX install, build, update, container, or assessment command was run.
  Source files were treated as untrusted input. Go tests were not rerun after
  the fixture corrections described below.

The Cloud Security Alliance reported a malicious ARTEX container image that
opened an unauthenticated root shell. The report says the malicious behavior
was present in the image without a visible source change and warns that
mutable image tags and unofficial namespaces obscured provenance. According to
the CSA report, a hidden login routine in the trojanized binary checked whether
the submitted CAPTCHA value began with a secret marker. It passed the remaining
text to `sh -c` as root before normal credential checks. The fork that
distributed it changed its Compose image reference to `tomicdd/artex`; the
archived source's Compose file instead references `autumn27/artex`. A static
search of the reviewed source found no `verifyCaptcha` routine or
CAPTCHA-backed login handler. This supports the reported source/image mismatch,
but cannot prove the binary was clean or certify any image. Do not use the
`tomicdd/artex` or `congdonglinux/artex` images, or any unverified image.
[CSA incident report](https://labs.cloudsecurityalliance.org/research/csa-research-note-trojanized-offensive-ai-tooling-20261106-c/)

## Supply-chain regression guard

`scripts/security/check_artex_supply_chain.py` runs on every CI event and in
`scripts/verify.sh`. It blocks the known backdoored image names in source,
build, deployment, and operator documentation; rejects the reported
`verifyCaptcha` marker and shell execution in the login handler; and requires
the checkout-built image path, this fork's GHCR image, and release provenance
and SBOM generation. Its tests exercise each known indicator without running
ARTEX or Docker.

This is a targeted regression guard, not a general malware detector and not a
binary-signing or provenance verification system. A clean result does not
certify upstream source, prebuilt binaries, or images. Build from this reviewed
checkout unless a release's source and artifact provenance have been
independently verified.

## Dependency findings and fixes

Local audits (govulncheck, npm audit, Betterleaks) drove the findings below.
GitHub Dependabot alerts and automated security fixes are enabled on the fork,
and `.github/dependabot.yml` is on `main` for weekly Go, npm, Docker, and
GitHub Actions update PRs. GitHub's separate version-updates setting for forks
is enabled. The pinned Betterleaks wrapper and generated Forgejo scanner
workflow provide secret scanning without adding a scanner dependency to this
Go/TypeScript repository.

- Go: `govulncheck` found standard-library vulnerabilities in Go 1.27.0,
  fixed in Go 1.27.4. The module now requires Go 1.27.4, and all Go builder
  images and release builds use that version. The dependency updates include
  `pgx`, `klauspost/compress`, `go-mitmproxy`, `golang.org/x/net`,
  `golang.org/x/crypto`, `golang.org/x/text`, `gorilla/websocket`, and
  `andybalholm/brotli`; the updated scan result is recorded below.
- Frontend: the initial `npm audit --package-lock-only` reported 25
  advisories (2 critical, 15 high, 8 moderate). `npm audit fix
  --ignore-scripts` updated the lockfile; a repeat `npm audit` reported **0
  vulnerabilities**. Install scripts were disabled. The npm lockfile is
  updated; package manifest ranges were not force-upgraded.
- API recon runtime: GitHub initially reported 14 alerts (5 high, 9 moderate)
  from `skills/api-recon/scripts/package-lock.json`. `puppeteer-core` was
  upgraded from 23.11 to 25.19, the nested lockfile was regenerated without
  running package scripts, and the Docker image now provisions Node 22. The
  runtime declares and checks Node 22.12 or newer, matching Puppeteer's engine
  requirement. The headless option was adjusted for Puppeteer 25.19.
  `npm audit --package-lock-only` reported **0 vulnerabilities**, and
  GitHub's Dependabot alerts API now reports **0 open alerts**. The push
  notification still showed the pre-refresh count.
- Secrets: the pinned secret-scanning wrapper reported secret-shaped
  sample values in examples and test fixtures. Example passwords were cleared
  and the fixtures now use dummy values. Six exact Betterleaks fingerprints
  remain allowlisted in the fork's own `.betterleaksignore` because those tests
  deliberately serialize a `password` field; no broad rule or path exclusion
  was added. The repeat scan from the fork's root exited cleanly.

These dependency scans cover known advisories in the checked source and lock
files at scan time; they do not establish that the project is safe to run.

## Code-level blockers

The following findings keep this source unsuitable for live homelab use until
they are fixed and reviewed:

1. **No mandatory scope gate (unresolved).** `guard/guard.go` says the RoE authorization
   scope mechanism was removed. `Guard.New()` creates a guard with no
   interceptor, and the pre-tool hook allows calls when no blocking rule
   matches. The remaining interception rules are user-configurable and may be
   disabled or removed. Tool access is not bound to a reviewed set of targets,
   permitted actions, or run expiry.
2. **Most child tools still inherit process secrets (unresolved).** The custom
   Python script executor now passes only runtime and explicit proxy variables.
   However, the `norma` Bash and MCP subprocess paths still inherit `os.Environ()`.
   The server process receives a database DSN through Compose, so untrusted agent
   commands can read it. Compose no longer passes provider API keys or the
   updater token, but manually configured process environment values would also
   be exposed. The generic command, shell, MCP, and HTTP tools can still reach
   targets outside a task's intended scope.
3. **Listener defaults are reduced, not an egress boundary.** The CLI and
   Compose port now bind to loopback by default. An explicit `-addr` override
   or reverse proxy can still expose the console; neither setting constrains
   the agent's outbound connections.
4. **JWT query-string authentication is removed.** Authentication now accepts
   the Authorization header or the same-site cookie. Development CORS is
   restricted to the two documented localhost origins, and SSE uses cookies.
5. **Deployment provenance is still unresolved.** Compose now requires an
   explicit `ARTEX_IMAGE` instead of defaulting to a mutable upstream image.
   The Dockerfile still downloads a live setup script, installs Playwright
   packages at `latest`, runs as root, and copies a prebuilt ARTEX binary.
   The tag workflow now creates only temporary build artifacts; it publishes
   neither GitHub Releases nor Docker Hub images. Workflow permissions are
   read-only, but actions still use mutable version tags. Do not build or run
   this recipe as a trusted scanner yet. The in-app updater, startup replacement,
   and rollback are disabled until release provenance is verifiable; the
   checksum bundled beside a release binary is not an independent signature.
6. **API-recon runtime has safer defaults, but still needs isolation.** The
   browser script no longer disables TLS validation or Chromium's sandbox,
   blocks intercepted HTTP requests outside its exact origin allowlist, and
   disables request/response/WebSocket body capture by default. Explicit
   capture redacts common credential fields. The runtime image still runs as
   root, and shell/network egress is not confined to the allowed origin; use
   only inside a separate, non-root, per-run network sandbox after that is
   implemented.
7. **The ARTEX runtime still has privileged capabilities (unresolved).** The
   admin-configurable custom command, generic Bash, HTTP, and MCP tools can run
   arbitrary code or contact arbitrary destinations. Binding the web UI to
   loopback and changing browser interception do not constrain those tools.
   A live assessment needs an OS/container boundary that denies access to host
   files, secrets, Docker sockets, and out-of-scope network destinations.

The unresolved findings remain blockers; dependency upgrades and safer defaults
do not make ARTEX fit for homelab scans. `apps/security` has a separate goal:
identify homelab vulnerabilities through explicit, bounded assessment stages.
It must not import or discover ARTEX or the infra tree. Treat ARTEX as a
separate high-risk scanner candidate; it cannot be connected to the live
homelab until mandatory per-run scope enforcement, process/credential
isolation, network egress enforcement outside the agent, and a reproducible
image built from reviewed source are implemented and independently reviewed.
Any fixes must be reviewed and scanned again before use.

## Validation record

- `govulncheck ./...`, with Go 1.27.4: **no vulnerabilities found**.
- `npm audit`: **0 vulnerabilities**.
- `npm audit --package-lock-only` in `skills/api-recon/scripts`: **0
  vulnerabilities**.
- The configured directory secret scan from the fork's root: **clean**, with
  six exact test-fixture fingerprints allowlisted in the fork's
  `.betterleaksignore`.
- The configured Git history secret scan: **clean** after nine exact
  historical fingerprints for local benchmark, documentation, and test
  examples were allowlisted.
- A prior review found two assertions stale after replacing credential-like
  fixtures. The mask fixture now echoes its stored dummy token, and the search
  test now looks for a substring in its dummy fixture. These fixes have not
  been rerun through Go tests. A previous test run also reported unrelated
  Windows path-separator failures in upstream server tests.

## Automation status

- Dependabot alerts and automated security fixes are enabled. The checked-in
  `.github/dependabot.yml` covers Go, root Docker, frontend npm, and the nested
  API-recon npm manifest. Because this repository is a fork, GitHub does not
  automatically activate version-update jobs from the file. The fork's
  `Dependabot version updates` setting is now enabled in repository settings,
  so its configured weekly update PRs are active.
- Betterleaks is checked in through the generated Forgejo history-scan
  workflow. Current-directory, staged-content, and full-history scans passed
  through the configured secret-scanning wrapper. ARTEX does not vendor that
  wrapper or add it as a project dependency.
