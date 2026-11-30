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
allow:
  - name: example-docs
    pattern: 'example\.com$'
```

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
- sets `privileged: true`,
- mounts a container-runtime socket,
- detaches `artex` from the internal network or removes its `HTTP_PROXY`
  route through `egress-proxy`, or sets a non-empty `NO_PROXY`.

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

## Known limits

- The sandbox constrains the network, not the provenance of the image or
  the handling of credentials; those gates remain open in
  [ADR-0001](adr/0001-artex-homelab-safety-boundary.md).
