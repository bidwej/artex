# Forgejo CI

The authoritative test workflow is `.forgejo/workflows/ci.yml`. GitHub remains
the code push destination; Forgejo runs the test workflow when the mirrored
`main` branch receives a push. The workflow can also be started manually from
Forgejo Actions.

## Runner requirements

The workflow uses the existing `self-hosted` runner label. It needs a Linux
runner with the Docker backend because the Go integration jobs start a
PostgreSQL service container. The runner must also be able to pull the test
service image and download pinned actions and toolchains.

Keep this runner isolated from homelab credentials, production hosts, and the
Forgejo server's own Docker daemon. It executes repository code and third-party
actions. Do not mount the Docker socket or host secrets into ARTEX application
containers; use a dedicated runner backend with disposable job containers.

## Trigger and token scope

CI runs for pushes to `main` and manual dispatch. It does not run pull-request
code: Forgejo's automatic workflow token can write to the repository on trusted
pushes, and Forgejo does not apply GitHub's `permissions:` restrictions. The
checkout action does not persist credentials, and workflow commands remove the
automatic token from the environment before running repository scripts.

The Go, web, shell, Python, supply-chain, and vulnerability checks run on every
workflow start. Path-based job filtering is intentionally omitted so the
workflow does not depend on GitHub-specific pull-request APIs.

Run the same checks locally with `./scripts/verify.sh`; use `--full` for race
checks and static web export, and `--security` for `govulncheck`.
