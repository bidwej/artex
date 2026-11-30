# ARTEX source security review

Reviewed 2026-11-29. This is a static source and dependency review of the
`bidwej/artex` fork, kept as a sibling checkout outside this repository; it is
not a deployment or runtime approval.

## Source and scope

- Repository: [`bidwej/artex`](https://github.com/bidwej/artex), forked from
  the public archival copy [`Hinln/ARTEX`](https://github.com/Hinln/ARTEX).
- Reviewed base: `e6ec56999175509551a1e43a3ee3b053d0941bd9` (v0.3.15). The
  fork's `main` adds reviewed fixture-hardening, dependency-bump and
  scan-allowlist commits on top of it.
- The original source project was withdrawn. The pinned archival commit gives
  a reproducible source reference, but does not establish maintainer identity,
  release provenance, or safe binaries.
- No ARTEX install, update, container, or assessment command was run. Source
  files were treated as untrusted input; unit tests of the touched packages
  were run from the reviewed fork checkout only.

The Cloud Security Alliance reported a malicious ARTEX container image that
opened an unauthenticated root shell. The report says the malicious behavior
was present in the image without a visible source change and warns that
mutable image tags and unofficial namespaces obscured provenance. This incident
does not prove that the pinned source commit contains that backdoor, and this
static review cannot certify the source as malware-free. Do not use the
`tomicdd/artex` or `congdonglinux/artex` images, or any unverified image.
[CSA incident report](https://labs.cloudsecurityalliance.org/research/csa-research-note-trojanized-offensive-ai-tooling-20261106-c/)

## Dependency findings and fixes

Local audits (govulncheck, npm audit, Betterleaks) drove the findings below.
Native GitHub Dependabot (`.github/dependabot.yml`) is enabled on this fork for
weekly gomod, npm and Docker dependency PRs; it is separate from GitHub
Actions, and no Actions workflow was added.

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
- `eai secret-scan dir` from the fork's root: **clean**, with six exact
  test-fixture fingerprints allowlisted in the fork's `.betterleaksignore`.
- `go test ./notify/ ./db/ ./traffic/` and the touched `server` auth test pass
  on the fork's `main`. The rest of the `server` suite has pre-existing
  Windows path-separator failures in files this review did not touch.
