# ARTEX source security review

Reviewed 2026-11-29. This is a static source and dependency review of the
standalone `bidwej/artex` fork; it is not a deployment or runtime approval.

## Source and scope

- Repository: [`bidwej/artex`](https://github.com/bidwej/artex), forked from
  the public archival copy [`Hinln/ARTEX`](https://github.com/Hinln/ARTEX).
- Reviewed ARTEX source: `972eb05`, based on archived v0.3.15 commit
  `e6ec56999175509551a1e43a3ee3b053d0941bd9`. Current `main` also contains
  the Dependabot configuration, dependency fixes, and this review document.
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

## Dependency findings and fixes

Local audits (govulncheck, npm audit, Betterleaks) drove the findings below.
GitHub Dependabot alerts and automated security fixes are enabled on the fork,
and `.github/dependabot.yml` is on `main` for weekly Go, npm and Docker update
PRs. GitHub requires an additional version-updates setting for forks; that
setting has not been verified. The existing GitHub release workflow was not
changed. eai-core supplies the pinned Betterleaks wrapper and generated
Forgejo scanner workflow; it is not added as a private Python dependency of
this Go/TypeScript project.

- Go: `govulncheck@v1.10.0` initially reported reachable module and Go
  standard-library vulnerabilities. The fork checkout now upgrades
  `klauspost/compress`, `golang.org/x/net`, `golang.org/x/crypto`,
  `gorilla/websocket`, and `andybalholm/brotli`, and pins `go1.26.11` in
  `go.mod`. A repeat scan reported **no vulnerabilities found**.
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
- Secrets: the eai-core `eai secret-scan dir` wrapper reported secret-shaped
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

1. **No mandatory scope gate.** `guard/guard.go` says the RoE authorization
   scope mechanism was removed. `Guard.New()` creates a guard with no
   interceptor, and the pre-tool hook allows calls when no blocking rule
   matches. The remaining interception rules are user-configurable and may be
   disabled or removed. Tool access is not bound to a reviewed set of targets,
   permitted actions, or run expiry.
2. **Child tools inherit process secrets.** `server/customtool.go` builds the
   Python tool environment from `os.Environ()`. ARTEX reads model API keys in
   `agent/provider.go`, so a custom tool can read credentials and other server
   secrets available to the parent process.
3. **Network exposure is easy.** The CLI defaults to `:8787`, and
   `docker-compose.yml` publishes `8787:8787` on all host interfaces. An
   operator can unintentionally expose the console beyond loopback.
4. **JWT query-string support leaks credentials.** `server/auth.go` accepts
   `?token=` as an authentication source. URLs can be copied into browser
   history, access logs, or monitoring systems.
5. **Build inputs are not reproducible enough for a trusted runtime.** The
   Dockerfile pipes a live NodeSource setup script into a shell, installs
   Playwright packages at `latest`, runs as root, and consumes a prebuilt
   ARTEX binary. The Compose file uses the mutable `autumn27/artex:latest`
   image by default. Do not use the upstream Dockerfile or Compose file as a
   trusted deployment recipe.

These findings were documented, not represented as fixed by dependency bumps.
Do not install, build, or run ARTEX against the homelab. A future live
evaluation requires a separate reviewed design that adds mandatory per-run
scope enforcement, isolates the runtime and its child processes, prevents raw
provider keys from entering the agent environment, limits network reachability,
and verifies a reproducible image from reviewed source. Any forked fixes must
be reviewed and scanned again before use.

## Validation record

- `govulncheck@v1.10.0 ./...`, with Go 1.26.11: **no vulnerabilities found**.
- `npm audit`: **0 vulnerabilities**.
- `npm audit --package-lock-only` in `skills/api-recon/scripts`: **0
  vulnerabilities**.
- `eai secret-scan dir .` from the fork's root: **clean**, with six exact
  test-fixture fingerprints allowlisted in the fork's `.betterleaksignore`.
- `eai secret-scan history`: **clean** after nine exact historical fingerprints
  for local benchmark, documentation, and test examples were allowlisted.
- A prior review found two assertions stale after replacing credential-like
  fixtures. The mask fixture now echoes its stored dummy token, and the search
  test now looks for a substring in its dummy fixture. These fixes have not
  been rerun through Go tests. A previous test run also reported unrelated
  Windows path-separator failures in upstream server tests.

## Automation status

- Dependabot alerts and automated security fixes are enabled. The checked-in
  `.github/dependabot.yml` covers Go, root Docker, frontend npm, and the nested
  API-recon npm manifest. Because this repository is a fork, GitHub does not
  automatically activate version-update jobs from the file; the fork's
  `Dependabot version updates` setting must also be enabled in repository
  settings. The config file alone does not prove recurring update PRs are
  active.
- Betterleaks is checked in through the generated Forgejo history-scan
  workflow. Current-directory, staged-content, and full-history scans passed
  through the eai-core `eai secret-scan` wrapper. ARTEX does not vendor eai-core
  or add it as a project dependency.
