#!/usr/bin/env python3
"""Reject known ARTEX trojan indicators in code and deployment inputs.

This is a narrow regression guard for the reported ARTEX image backdoor. It is
not a general malware scanner and does not establish binary provenance.
"""

from __future__ import annotations

import re
import sys
from dataclasses import dataclass
from pathlib import Path


FORBIDDEN_IMAGES = ("tomicdd/artex", "congdonglinux/artex")
SOURCE_SUFFIXES = {".go", ".md", ".sh", ".yml", ".yaml", ".dockerfile"}
IOC_ALLOWLIST = {Path("SECURITY_REVIEW.md")}
SKIP_DIRECTORIES = {".git", "node_modules", "out", "dist", "vendor"}
AUTH_SHELL = re.compile(
    r'''\bexec\.Command(?:Context)?\s*\(\s*["'](?:/bin/)?(?:sh|bash)["']\s*,\s*["']-c["']''',
    re.IGNORECASE,
)


@dataclass(frozen=True)
class Finding:
    path: Path
    reason: str

    def __str__(self) -> str:
        return f"{self.path.as_posix()}: {self.reason}"


def inspect_file(path: Path, content: str) -> list[Finding]:
    """Return policy violations found in one source or deployment file."""
    findings: list[Finding] = []
    lowered = content.lower()

    is_dockerfile = path.name.lower().startswith("dockerfile")
    if path.suffix.lower() in SOURCE_SUFFIXES or is_dockerfile:
        for image in FORBIDDEN_IMAGES:
            if image in lowered and path not in IOC_ALLOWLIST:
                findings.append(Finding(path, f"forbidden trojanized image reference: {image}"))
        if "ghcr.io/baarai/artex" in lowered:
            findings.append(
                Finding(path, "deployment instructions must use this fork's image, not the upstream image")
            )

    if path.suffix.lower() == ".go" and "verifycaptcha" in lowered:
        findings.append(
            Finding(path, "the reported CAPTCHA-triggered login backdoor marker is present")
        )

    if path.name == "auth.go" and AUTH_SHELL.search(content):
        findings.append(
            Finding(path, "login/authentication code must not execute a shell command")
        )

    return findings


def _source_paths(root: Path) -> list[Path]:
    return sorted(
        path
        for path in root.rglob("*")
        if path.is_file()
        and (path.suffix.lower() in SOURCE_SUFFIXES or path.name.lower().startswith("dockerfile"))
        and not any(part in SKIP_DIRECTORIES for part in path.relative_to(root).parts)
    )


def _service_body(compose_text: str, service_name: str) -> str | None:
    match = re.search(
        rf"(?ms)^  {re.escape(service_name)}:\s*\n(.*?)(?=^  [A-Za-z0-9_-]+:\s*$|^volumes:\s*$|\Z)",
        compose_text,
    )
    return match.group(1) if match else None


def inspect_repository(root: Path) -> list[Finding]:
    """Check known indicators and the expected source-built image paths."""
    findings = [
        finding
        for path in _source_paths(root)
        for finding in inspect_file(path.relative_to(root), path.read_text(encoding="utf-8"))
    ]

    source_compose_path = root / "docker-compose.yml"
    source_compose = source_compose_path.read_text(encoding="utf-8")
    service = _service_body(source_compose, "artex")
    source_images = re.findall(r"(?m)^    image:\s*(\S+)\s*$", service or "")
    if (
        service is None
        or not re.search(r"(?m)^    build:\s*\n      context:\s*\.\s*$", service)
        or any(image != "artex:local" for image in source_images)
    ):
        findings.append(
            Finding(
                Path("docker-compose.yml"),
                "the artex service must build from this reviewed checkout",
            )
        )

    ghcr_compose_path = root / "docker-compose.ghcr.yml"
    ghcr_compose = ghcr_compose_path.read_text(encoding="utf-8")
    ghcr_service = _service_body(ghcr_compose, "artex")
    ghcr_images = re.findall(r"(?m)^    image:\s*(\S+)\s*$", ghcr_service or "")
    if ghcr_service is None or not ghcr_images or any(
        not image.startswith("ghcr.io/bidwej/bidwej-artex:") for image in ghcr_images
    ):
        findings.append(
            Finding(
                Path("docker-compose.ghcr.yml"),
                "the prebuilt service must use this fork's GHCR image",
            )
        )

    release_path = root / ".github" / "workflows" / "release.yml"
    release_workflow = release_path.read_text(encoding="utf-8")
    if "ghcr.io/${{ github.repository }}" not in release_workflow:
        findings.append(
            Finding(release_path.relative_to(root), "release images must publish from this repository")
        )
    if not re.search(r"(?m)^\s+provenance:\s*true\s*$", release_workflow):
        findings.append(Finding(release_path.relative_to(root), "release image provenance must be enabled"))
    if not re.search(r"(?m)^\s+sbom:\s*true\s*$", release_workflow):
        findings.append(Finding(release_path.relative_to(root), "release image SBOM generation must be enabled"))
    if "ghcr.io/${{ github.repository }}-${{ matrix.name }}" not in release_workflow:
        findings.append(
            Finding(release_path.relative_to(root), "sandbox images must publish under this fork's namespace")
        )

    for compose_name in ("docker-compose.yml", "docker-compose.ghcr.yml"):
        compose_path = root / compose_name
        compose_text = compose_path.read_text(encoding="utf-8")
        panel = _service_body(compose_text, "artex")
        runner = _service_body(compose_text, "artex-runner")
        if panel is None or "/var/run/docker.sock" in panel:
            findings.append(
                Finding(Path(compose_name), "the ARTEX panel must never mount the Docker socket")
            )
        elif (
            "ARTEX_SANDBOX: ${ARTEX_SANDBOX:-required}" not in panel
            or "ARTEX_RUNNER_TOKEN" not in panel
            or "runner-net" not in panel
            or "artex-runner:" not in panel
        ):
            findings.append(
                Finding(Path(compose_name), "the panel must require the authenticated sandbox runner by default")
            )
        if (
            runner is None
            or "/var/run/docker.sock:/var/run/docker.sock" not in runner
            or "runner-net" not in runner
            or "ports:" in runner
            or compose_text.count("/var/run/docker.sock:/var/run/docker.sock") != 1
            or not re.search(r"(?m)^  runner-net:\s*\n    internal:\s*true\s*$", compose_text)
        ):
            findings.append(
                Finding(
                    Path(compose_name),
                    "only the internal, un-published runner service may mount the Docker socket",
                )
            )
        if compose_name == "docker-compose.ghcr.yml":
            expected_images = {
                "artex": "ghcr.io/bidwej/bidwej-artex:",
                "artex-runner": "ghcr.io/bidwej/bidwej-artex-runner:",
                "artex-worker": "ghcr.io/bidwej/bidwej-artex-worker:",
                "artex-egress-proxy": "ghcr.io/bidwej/bidwej-artex-egress-proxy:",
            }
            for service_name, expected_prefix in expected_images.items():
                body = _service_body(compose_text, service_name)
                images = re.findall(r"(?m)^    image:\s*(\S+)\s*$", body or "")
                if not images or any(not image.startswith(expected_prefix) for image in images):
                    findings.append(
                        Finding(
                            Path(compose_name),
                            f"{service_name} must use this fork's {expected_prefix[:-1]} package",
                        )
                    )

    for removed_path in (Path("skills/php2shell"), Path("scripts/poc/php2shell")):
        if any((root / removed_path).rglob("*")):
            findings.append(
                Finding(removed_path, "the Defender-flagged PHP2Shell PoC/skill must stay out of the checkout")
            )

    update_check_path = root / "server" / "update_check.go"
    update_check = update_check_path.read_text(encoding="utf-8")
    if "https://api.github.com/repos/bidwej/bidwej-artex/releases/latest" not in update_check:
        findings.append(
            Finding(update_check_path.relative_to(root), "update checks must target this fork's releases")
        )

    release_link_path = (
        root / "web" / "src" / "app" / "(main)" / "_components" / "main-content.tsx"
    )
    release_link = release_link_path.read_text(encoding="utf-8")
    if 'https://github.com/bidwej/bidwej-artex/releases' not in release_link:
        findings.append(
            Finding(release_link_path.relative_to(root), "the UI release link must target this fork")
        )

    return findings


def main() -> int:
    root = Path(__file__).resolve().parents[2]
    findings = inspect_repository(root)
    if findings:
        for finding in findings:
            print(f"ERROR: {finding}", file=sys.stderr)
        return 1

    print("ARTEX source and image supply-chain guard passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
