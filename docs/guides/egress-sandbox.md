# Egress sandbox operator guide

ARTEX's sandboxed deployment (`docker-compose.sandbox.yml`) gives the agent
exactly one route off its container network: an allowlisting Squid proxy
whose ACLs are generated from `config/egress.yaml`. If a destination is not
in the allowlist, there is no network path to it — enforcement lives outside
the untrusted agent process (ADR-0002).

## Layout

- `config/egress.yaml` — the only network authority: named, suffix-anchored
  hostname regexes, deny-by-default. Start from `config/egress.example.yaml`.
- `sandbox/` — Go package: strict allowlist loading and matching
  (`Load`, `Allowed`), proxy ACL rendering (`SquidConf`), and the static
  compose guards (`CheckCompose`, `CheckSandboxCompose`).
- `docker-compose.sandbox.yml` — `artex` + `postgres` on the internal
  `artex-sandbox` network; `egress-proxy` is the only service with a second
  network and therefore the only off-network route.
- `cmd/egress-render` — renders `sandbox/squid.conf` from the allowlist.
- `cmd/sandboxcheck` — preflight: validates the allowlist and compose files
  before booting anything.

## Allowlist rules

Each rule is a suffix regex over bare hostnames:

```yaml
version: 1
bind: 10.89.10.2   # the proxy's address on the internal network; required
allow:
  - name: example-docs
    pattern: 'example\.com$'
```

- `bind` is where the proxy listens. It must be a specific IP — a wildcard
  listener would be an open relay on the proxy's egress-side interface.

- `example\.com$` allows `example.com` and `api.example.com`; it denies
  `notexample.com`, `evil-example.com`, and `example.com.evil.org`
  (matching is domain-boundary aware).
- Patterns must not contain a scheme, port, path, or userinfo — a bare
  hostname only. A leading `^` is accepted and ignored; the pattern must end
  with `$`.
- An IP literal is reachable only from a rule that names it exactly, e.g.
  `^203\.0\.113\.7$`.
- The proxy resolves destination names itself on the egress side; the
  sandbox has no resolver (`dns: 127.0.0.1` on every sandboxed service,
  in-sandbox references by static IP).
- An empty `allow:` list denies everything (fail closed).

One bad rule fails the whole load — a typo can never silently widen or
narrow the boundary.

## Running

```sh
cp config/egress.example.yaml config/egress.yaml   # edit the allowlist
go run ./cmd/egress-render                          # writes sandbox/squid.conf
go run ./cmd/sandboxcheck                           # preflight, fails closed
docker compose -f docker-compose.sandbox.yml up
```

`sandboxcheck` exits non-zero on any invalid rule, any host-networked /
privileged / runtime-socket-mounted compose service, or any sandboxed
service missing its proxy route — fix the config before booting.

## What the guards catch

`go test ./sandbox/` runs on every build and parses every runtime compose
file in the repo. It fails before any container boots if a change:

- sets `network_mode: host` or `pid: host`,
- sets `privileged: true` or adds `NET_ADMIN`/`NET_RAW`/`SYS_ADMIN` caps,
- mounts a container-runtime socket,
- publishes a port (exposing the proxy or the untrusted agent to the host),
- detaches `artex` from the internal network or removes its `HTTP_PROXY`
  route through `egress-proxy`, or sets a non-empty `NO_PROXY`,
- pins DNS to anything but loopback (a live resolver is a DNS-exfil path),
- uses a mutable image tag in the sandbox compose (a re-push could swap the
  enforcement point),
- omits `mem_limit`/`pids_limit` on any sandbox service (a runaway or
  fork-bombing agent would starve the host), or
- hands the agent a credential-looking environment variable (`*_KEY`,
  `*_TOKEN`, `*_SECRET`, `*_PASSWORD`).

## Credentials inside the sandbox

The compose file must not pass the agent any secret: the guard rejects
credential-looking environment keys outright. The database needs no
password — postgres trusts its single client on the isolated internal
network (`POSTGRES_HOST_AUTH_METHOD=trust`, scoped to this sandbox and
the guard and must never be copied elsewhere). An LLM endpoint, if used,
is reached through the proxy and allowlisted by hostname; provider keys
stay outside the sandbox entirely.

`docker-compose.bench.yml` (the local TSec benchmark harness) is excluded
from the guard by name with its reason recorded in the test; it is not a
runtime deployment path and must never carry homelab targets or credentials.

## Live runtime guard

The static guards parse compose files, but the strongest check actually
boots the boundary. With Podman available:

```sh
ARTEX_RUNTIME_GUARD=1 go test -tags guard ./sandbox/ -run TestRuntimeEgress -v
```

This creates a throwaway internal network, runs Squid with the rendered
ACL, and plays the untrusted agent from a client container with **pinned
loopback DNS** — the same posture as the compose file. It fails the run if
a direct connection reaches the internet, if the client can resolve a name
even with the proxy bypassed (the DNS-exfil check), if a non-allowlisted
host is served through the proxy, or if the client can reach the proxy
itself.
Verified 2026-11-30 on the Windows/Podman host: all probes held; the run
cleans up its networks and containers even on failure.

### Scheduled run

The guard also runs daily at 06:17 via the platform scheduler, installed by a
cross-platform Go command (works on Windows, Linux, and macOS):

```sh
go run ./cmd/guardtask install   # register + smoke-test once
go run ./cmd/guardtask run       # just run the guard now
go run ./cmd/guardtask remove    # drop the schedule
```

On Windows it registers the "ARTEX Runtime Egress Guard" scheduled task; on
Linux/macOS it appends a line to the user's crontab.

## Image provenance

Measured 2026-11-29 against `registry-1.docker.io`: both pinned digests
resolve (HTTP 200), so the Squid and Postgres enforcement points are
content-addressed. Neither pin equals today's tag head (`ubuntu/squid:latest`
moved to `6a097f68…`, `postgres:16-alpine` to `f2f98726…`), which is the
point of pinning — the tags cannot move the boundary under us.

What the digests do **not** give is trust: no signature verifier
(cosign/notation) is installed and Docker Hub publishes no per-tag signature
data for these repos, so who built the base layers is unverified. Review the
`ubuntu/squid` and `postgres` Dockerfiles before treating them as trusted,
and treat the ARTEX source-to-image build the same way; this is an open
ADR-0001 gate, recorded in the ADR-0002 amendment.

## Known limits

- The sandbox constrains the network, resources, and credential flow, but
  not the provenance of the images: digest pinning guarantees immutability,
  not trust. The provenance/signing gate and the live-target authorization
  gate remain open in
  [ADR-0001](adr/0001-artex-homelab-safety-boundary.md), and ARTEX remains
  unapproved for scanning the bidwej homelab. The authorization flow is
  drafted, not in force, as
  [ADR-0003](adr/0003-live-target-authorization-flow.md) (Proposed).
- The runtime guard pulls images and fetches a real allowlisted host, so it
  needs Podman and network. The scheduled task covers daily assurance; also
  run it by hand after any change to `sandbox/`, the sandbox compose, or the
  rendered proxy config, and after any Podman/Squid upgrade.
