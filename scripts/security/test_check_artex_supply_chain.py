#!/usr/bin/env python3
"""Regression tests for the ARTEX source and image supply-chain guard."""

from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from check_artex_supply_chain import inspect_file, inspect_repository


class InspectFileTests(unittest.TestCase):
    def test_rejects_known_backdoored_image_names_in_compose(self) -> None:
        findings = inspect_file(
            Path("docker-compose.yml"),
            "services:\n  artex:\n    image: tomicdd/artex:latest\n",
        )
        self.assertEqual(len(findings), 1)
        self.assertIn("tomicdd/artex", findings[0].reason)

    def test_rejects_upstream_registry_in_deployment_docs(self) -> None:
        findings = inspect_file(
            Path("docker-compose.ghcr.yml"),
            "services:\n  artex:\n    image: ghcr.io/baarai/artex:latest\n",
        )
        self.assertEqual(len(findings), 1)
        self.assertIn("this fork's image", findings[0].reason)

    def test_rejects_captcha_backdoor_marker_in_go_source(self) -> None:
        findings = inspect_file(Path("server/auth.go"), "func verifyCaptcha() {}\n")
        self.assertEqual(len(findings), 1)
        self.assertIn("backdoor marker", findings[0].reason)

    def test_rejects_shell_execution_in_authentication_code(self) -> None:
        findings = inspect_file(
            Path("server/auth.go"),
            'func login() { exec.Command("sh", "-c", "id") }\n',
        )
        self.assertEqual(len(findings), 1)
        self.assertIn("must not execute a shell", findings[0].reason)

    def test_allows_normal_login_and_build_from_checkout(self) -> None:
        findings = inspect_file(
            Path("server/auth.go"),
            'func login() { exec.CommandContext(ctx, "artex-helper", "--version") }\n',
        )
        self.assertEqual(findings, [])


class RepositoryPolicyTests(unittest.TestCase):
    def _write_project(self, root: Path) -> None:
        (root / "docker-compose.yml").write_text(
            "services:\n  postgres:\n    image: postgres:16\n"
            "  artex:\n    build:\n      context: .\n    image: artex:local\n"
            "    depends_on:\n      artex-runner:\n        condition: service_healthy\n"
            "    environment:\n      ARTEX_SANDBOX: ${ARTEX_SANDBOX:-required}\n"
            "      ARTEX_RUNNER_TOKEN: ${ARTEX_RUNNER_TOKEN:?required}\n"
            "    networks:\n      - runner-net\n"
            "  artex-runner:\n    image: artex-runner:local\n"
            "    networks:\n      - runner-net\n"
            "    volumes:\n      - /var/run/docker.sock:/var/run/docker.sock\n"
            "    environment:\n      ARTEX_RUNNER_TOKEN: required\n"
            "networks:\n  runner-net:\n    internal: true\n",
            encoding="utf-8",
        )
        (root / "docker-compose.ghcr.yml").write_text(
            "services:\n  artex:\n"
            "    image: ghcr.io/bidwej/bidwej-artex:${ARTEX_IMAGE_TAG:-latest}\n"
            "    depends_on:\n      artex-runner:\n        condition: service_healthy\n"
            "    environment:\n      ARTEX_SANDBOX: ${ARTEX_SANDBOX:-required}\n"
            "      ARTEX_RUNNER_TOKEN: ${ARTEX_RUNNER_TOKEN:?required}\n"
            "    networks:\n      - runner-net\n"
            "  artex-runner:\n    image: ghcr.io/bidwej/bidwej-artex-runner:latest\n"
            "    networks:\n      - runner-net\n"
            "    volumes:\n      - /var/run/docker.sock:/var/run/docker.sock\n"
            "    environment:\n      ARTEX_RUNNER_TOKEN: required\n"
            "  artex-worker:\n    image: ghcr.io/bidwej/bidwej-artex-worker:latest\n"
            "  artex-egress-proxy:\n    image: ghcr.io/bidwej/bidwej-artex-egress-proxy:latest\n"
            "networks:\n  runner-net:\n    internal: true\n",
            encoding="utf-8",
        )
        workflow = root / ".github" / "workflows" / "release.yml"
        workflow.parent.mkdir(parents=True)
        workflow.write_text(
            "images: ghcr.io/${{ github.repository }}\n"
            "          images: ghcr.io/${{ github.repository }}-${{ matrix.name }}\n"
            "          provenance: true\n          sbom: true\n",
            encoding="utf-8",
        )
        auth_check = root / "server" / "update_check.go"
        auth_check.parent.mkdir()
        auth_check.write_text(
            'const updateCheckURL = "https://api.github.com/repos/'
            'bidwej/bidwej-artex/releases/latest"\n',
            encoding="utf-8",
        )
        release_link = root / "web" / "src" / "app" / "(main)" / "_components" / "main-content.tsx"
        release_link.parent.mkdir(parents=True)
        release_link.write_text(
            'const RELEASES_URL = "https://github.com/bidwej/bidwej-artex/releases";\n',
            encoding="utf-8",
        )

    def test_accepts_fork_build_and_provenance_policy(self) -> None:
        with TemporaryDirectory() as directory_name:
            root = Path(directory_name)
            self._write_project(root)
            self.assertEqual(inspect_repository(root), [])

    def test_rejects_untrusted_ghcr_image(self) -> None:
        with TemporaryDirectory() as directory_name:
            root = Path(directory_name)
            self._write_project(root)
            (root / "docker-compose.ghcr.yml").write_text(
                "services:\n  artex:\n    image: ghcr.io/BaaRai/ARTEX:latest\n",
                encoding="utf-8",
            )
            self.assertTrue(
                any(
                    "this fork's GHCR image" in finding.reason
                    for finding in inspect_repository(root)
                )
            )

    def test_rejects_removed_php2shell_poc_paths(self) -> None:
        with TemporaryDirectory() as directory_name:
            root = Path(directory_name)
            self._write_project(root)
            removed_poc = root / "scripts" / "poc" / "php2shell" / "payload.py"
            removed_poc.parent.mkdir(parents=True)
            removed_poc.write_text("# should stay absent\n", encoding="utf-8")
            self.assertTrue(
                any("PHP2Shell PoC/skill" in finding.reason for finding in inspect_repository(root))
            )


if __name__ == "__main__":
    unittest.main()
