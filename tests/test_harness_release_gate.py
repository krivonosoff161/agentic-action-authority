"""Build-only Harness pin and workflow regression checks; no network or publication."""
from __future__ import annotations

import email.message
import importlib.util
import json
import re
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("check_harness_release", ROOT / "tools/check_harness_release.py")
assert SPEC and SPEC.loader
gate = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(gate)


class HarnessReleaseGateTests(unittest.TestCase):
    def test_repository_pin_matches_platform_locks(self):
        self.assertEqual(gate.check(ROOT)["version"], "1.15.0")

    def _assert_workflows(self, checks: str, release: str):
        self.assertRegex(checks, r"(?m)^  pull_request:\n    branches: \[main\]$")
        self.assertRegex(checks, r"(?m)^  push:\n    branches: \[main\]$")
        self.assertRegex(checks, r"(?m)^    tags: \[[^\n\]]*\bv0\.5\.0\b[^\n\]]*\]$")
        self.assertRegex(release, r"(?m)^  workflow_dispatch:$")

        for content, job in ((checks, "build"), (release, "preflight")):
            section = content.split(f"  {job}:\n", 1)[1]
            section = re.split(r"(?m)^  [a-z][a-z-]+:\n", section, maxsplit=1)[0]
            job_start = section.split("    steps:\n", 1)[0]
            self.assertNotIn("    if:", job_start)
            self.assertNotIn("continue-on-error:", job_start)
            self.assertIn("    runs-on: ubuntu-latest", job_start)
            verify = section.split("      - name: Verify the publicly released Harness dependency", 1)[1]
            verify = verify.split("      - ", 1)[0]
            self.assertNotIn("        if:", verify)
            self.assertNotIn("continue-on-error:", verify)
            self.assertNotIn("||", verify)
            for requirement in (
                "shell: bash", "set -euo pipefail", "python tools/check_harness_release.py",
                "--require-hashes", "--index-url https://pypi.org/simple/",
                "gh attestation verify", "agentic_security_harness-1.15.0-py3-none-any.whl",
                "--repo krivonosoff161/agentic-security-harness",
                "--signer-workflow krivonosoff161/agentic-security-harness/.github/workflows/release.yml",
                "--source-ref refs/tags/v1.15.0", '--source-digest "$(cat "$RUNNER_TEMP/harness-source.txt")"',
                "--cert-oidc-issuer https://token.actions.githubusercontent.com",
                "--predicate-type https://slsa.dev/provenance/v1", "--deny-self-hosted-runners",
            ):
                self.assertIn(requirement, verify)
        self.assertIn("  publish:\n    needs: preflight", release)
        self.assertIn("  installed:\n", checks)
        guard = "          if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }"
        self.assertIn(
            "          python tools/release_gate.py self-test\n" + guard + "\n"
            "          python tests/test_harness_release_gate.py\n" + guard,
            checks,
        )

    def test_workflow_contract_and_mutations(self):
        checks = (ROOT / ".github/workflows/checks.yml").read_text("utf-8")
        release = (ROOT / ".github/workflows/release.yml").read_text("utf-8")
        self._assert_workflows(checks, release)
        mutations = [
            (checks.replace("  pull_request:", "  no_pull_request:"), release),
            (checks.replace("  build:\n", "  build:\n    if: false\n"), release),
            (checks.replace("--source-digest", "--different-flag"), release),
            (checks, release.replace("--signer-workflow", "--different-flag")),
            (checks, release.replace("gh attestation verify", "echo ignored")),
            (checks.replace("    tags: [v0.1.0, v0.1.1, v0.2.0, v0.3.0, v0.4.0, v0.5.0]",
                            "    tags: [v0.1.0]"), release),
            (checks.replace("dependency on the exact revision\n",
                            "dependency on the exact revision\n        continue-on-error: true\n"), release),
            (checks, release.replace("--deny-self-hosted-runners", "--deny-self-hosted-runners || true")),
            (checks, release.replace("dependency before publication\n",
                                     "dependency before publication\n        continue-on-error: true\n")),
            (checks.replace("--deny-self-hosted-runners", "--deny-self-hosted-runners || true"), release),
            (checks, release.replace("  publish:\n    needs: preflight",
                                     "  publish:\n    needs: unrelated")),
        ]
        for index, (broken_checks, broken_release) in enumerate(mutations):
            with self.subTest(mutation=index):
                with self.assertRaises((AssertionError, IndexError)):
                    self._assert_workflows(broken_checks, broken_release)

    def test_readme_links_resolve_in_source_and_metadata_rejects_relative_links(self):
        spec = importlib.util.spec_from_file_location("check_installed_wheel",
                                                     ROOT / "tools/check_installed_wheel.py")
        assert spec and spec.loader
        checker = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(checker)
        readme = (ROOT / "README.md").read_text("utf-8")
        checker.check_description_links(readme)
        with self.assertRaisesRegex(ValueError, "wheel_description_relative_link"):
            checker.check_description_links("[scope](docs/releases/v0.5.0.md)")
        prefix = "https://github.com/krivonosoff161/agentic-action-authority/blob/v0.5.0/"
        for target in re.findall(r"\]\(([^)]+)\)", readme):
            if target.startswith(prefix):
                self.assertTrue((ROOT / target.removeprefix(prefix).split("#", 1)[0]).is_file())

    def test_wheel_metadata_requires_exact_extras_and_base(self):
        spec = importlib.util.spec_from_file_location("check_installed_wheel",
                                                     ROOT / "tools/check_installed_wheel.py")
        assert spec and spec.loader
        checker = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(checker)
        reqs = [
            "cryptography==51.0.1",
            'agentic-security-harness==1.15.0; extra == "harness"',
            'agentic-security-harness==1.15.0; extra == "agent-framework"',
            'agent-framework-core==1.23.0; extra == "agent-framework"',
        ]
        def message(rows, extras=("harness", "agent-framework")):
            result = email.message.Message()
            for row in rows:
                result["Requires-Dist"] = row
            for extra in extras:
                result["Provides-Extra"] = extra
            return result
        checker.check_requires_dist(message(reqs))
        for index in (1, 2):
            for wrong in ("1.14.2", ">=1.15.0"):
                mutated = list(reqs)
                mutated[index] = mutated[index].replace("==1.15.0", wrong if wrong.startswith(">") else "==" + wrong)
                with self.subTest(index=index, wrong=wrong):
                    with self.assertRaisesRegex(ValueError, "wheel_requires_dist_mismatch"):
                        checker.check_requires_dist(message(mutated))
        for rows in (reqs[:-1], reqs + [reqs[1]]):
            with self.assertRaisesRegex(ValueError, "wheel_requires_dist_mismatch"):
                checker.check_requires_dist(message(rows))
        with self.assertRaisesRegex(ValueError, "wheel_provides_extra_mismatch"):
            checker.check_requires_dist(message(reqs, ("harness",)))

    def test_exact_pin_requires_both_locks_and_public_source_receipt(self):
        with tempfile.TemporaryDirectory() as scratch:
            tmp_path = Path(scratch)
            (tmp_path / "tools").mkdir()
            (tmp_path / "requirements").mkdir()
            receipt = tmp_path / "tools/harness-1.15.0-release.json"
            payload = {"source_sha": None, "wheel_sha256": None,
                       "version": "1.15.0", "wheel": gate.WHEEL}
            receipt.write_text(json.dumps(payload), "utf-8")
            with self.assertRaisesRegex(ValueError, "public Harness source SHA"):
                gate.check(tmp_path)
            payload.update(source_sha="a" * 40, wheel_sha256="b" * 64)
            receipt.write_text(json.dumps(payload), "utf-8")
            project = tmp_path / "pyproject.toml"
            source = (ROOT / "pyproject.toml").read_text("utf-8")
            project.write_text(source, "utf-8")
            for name in ("harness", "agent-framework"):
                mutated = source.replace(f'{name} = ["agentic-security-harness==1.15.0"',
                                         f'{name} = ["agentic-security-harness==1.14.2"')
                project.write_text(mutated, "utf-8")
                with self.subTest(extra=name):
                    with self.assertRaisesRegex(ValueError, "pyproject optional dependencies"):
                        gate.check(tmp_path)
            project.write_text(source, "utf-8")
            lock = "agentic-security-harness==1.15.0 --hash=sha256:" + "b" * 64 + "\n"
            for name in ("linux.txt", "windows.txt"):
                (tmp_path / "requirements" / name).write_text(lock, "utf-8")
            framework = tmp_path / "requirements/agent-framework.txt"
            framework.write_text("# SDK-only additions\n", "utf-8")
            self.assertEqual(gate.check(tmp_path), payload)
            framework.write_text(lock, "utf-8")
            with self.assertRaisesRegex(ValueError, "must not override"):
                gate.check(tmp_path)
            for alias in ("agentic_security_harness", "Agentic.Security.Harness", "agentic--security_harness"):
                with self.subTest(alias=alias):
                    alternative = lock.replace("agentic-security-harness", alias)
                    framework.write_text(alternative, "utf-8")
                    with self.assertRaisesRegex(ValueError, "must not override"):
                        gate.check(tmp_path)
                    framework.write_text("# no duplicate Harness pin\n", "utf-8")
                    platform = tmp_path / "requirements/windows.txt"
                    platform.write_text(lock + alternative, "utf-8")
                    with self.assertRaisesRegex(ValueError, "windows.txt"):
                        gate.check(tmp_path)
                    platform.write_text(alternative, "utf-8")
                    with self.assertRaisesRegex(ValueError, "windows.txt"):
                        gate.check(tmp_path)
                    platform.write_text(lock, "utf-8")
            framework.write_text("agentic-security-harness-extra==1.0 --hash=sha256:dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd\n", "utf-8")
            self.assertEqual(gate.check(tmp_path), payload)
            for malformed in ("-r nested.txt", "--requirement=nested.txt",
                              "-c constraints.txt", "https://example.invalid/a.whl",
                              "another-package @ https://example.invalid/a.whl"):
                framework.write_text(malformed + "\n", "utf-8")
                with self.assertRaisesRegex(ValueError, "unsupported requirement row"):
                    gate.check(tmp_path)
            framework.write_text("# valid empty fixture\n", "utf-8")
            (tmp_path / "requirements/windows.txt").write_text(lock.replace("b" * 64, "c" * 64), "utf-8")
            with self.assertRaisesRegex(ValueError, "windows.txt"):
                gate.check(tmp_path)


if __name__ == "__main__":
    unittest.main()
