"""Unit tests for scripts/guardrail_check.py."""

from __future__ import annotations

import contextlib
import io
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))

import guardrail_check


class UnicodeScanTests(unittest.TestCase):
    def test_clean_ascii_and_normal_utf8_pass(self) -> None:
        text = "def greet() -> str:\n    return 'olá — café'\n"
        self.assertEqual(
            guardrail_check.scan_text_for_hidden_unicode("app.py", text), []
        )

    def test_flags_bidi_override_trojan_source(self) -> None:
        text = "is_admin = False  # \u202e if is_admin:\n"
        findings = guardrail_check.scan_text_for_hidden_unicode("auth.py", text)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].line, 1)
        self.assertIn("U+202E", findings[0].detail)

    def test_flags_unicode_tag_and_variation_selector_supplement(self) -> None:
        hidden_tag = chr(0xE0061)
        hidden_vs = chr(0xE0100)
        text = f"# Skill instructions\nLine one.{hidden_tag}\nLine two.{hidden_vs}\n"
        findings = guardrail_check.scan_text_for_hidden_unicode("SKILL.md", text)
        self.assertEqual(len(findings), 2)
        self.assertEqual([f.line for f in findings], [2, 3])
        self.assertIn("U+E0061", findings[0].detail)
        self.assertIn("U+E0100", findings[1].detail)

    def test_flags_zero_width_space_and_midfile_bom(self) -> None:
        text = "\ufeffok\nline2\u200bhere\nline3\ufeffmid\n"
        findings = guardrail_check.scan_text_for_hidden_unicode("cfg.yaml", text)
        self.assertEqual(len(findings), 2)
        self.assertEqual([f.line for f in findings], [2, 3])

    def test_allows_emoji_zwj_but_flags_stealth_zwj_in_text(self) -> None:
        emoji_text = "Maintainer: \U0001f468\u200d\U0001f4bb\n"
        self.assertEqual(
            guardrail_check.scan_text_for_hidden_unicode("README.md", emoji_text), []
        )

        stealth_text = "cmd = 'in\u200dject'\n"
        findings = guardrail_check.scan_text_for_hidden_unicode("run.py", stealth_text)
        self.assertEqual(len(findings), 1)
        self.assertIn("U+200D", findings[0].detail)

    def test_scan_repo_unicode_does_not_skip_invalid_utf8_bytes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            env = {
                "PATH": os.environ.get("PATH", ""),
                "GIT_CONFIG_NOSYSTEM": "1",
                "GIT_CONFIG_GLOBAL": "/dev/null",
                "GIT_AUTHOR_NAME": "Test",
                "GIT_AUTHOR_EMAIL": "test@example.com",
                "GIT_COMMITTER_NAME": "Test",
                "GIT_COMMITTER_EMAIL": "test@example.com",
            }
            subprocess.run(
                ["git", "init", str(repo)], check=True, capture_output=True, env=env
            )
            payload = (
                b"# -*- coding: latin-1 -*-\n# \xff\n# "
                + "\u202e\U000e0061\U000e0100\n".encode()
            )
            (repo / "latin.py").write_bytes(payload)
            subprocess.run(
                ["git", "-C", str(repo), "add", "latin.py"],
                check=True,
                capture_output=True,
                env=env,
            )
            findings = guardrail_check.scan_repo_unicode(repo)
            self.assertEqual(len(findings), 3)

    def test_scan_repo_unicode_flags_nul_in_text_file_but_skips_binary(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            env = {
                "PATH": os.environ.get("PATH", ""),
                "GIT_CONFIG_NOSYSTEM": "1",
                "GIT_CONFIG_GLOBAL": "/dev/null",
                "GIT_AUTHOR_NAME": "Test",
                "GIT_AUTHOR_EMAIL": "test@example.com",
                "GIT_COMMITTER_NAME": "Test",
                "GIT_COMMITTER_EMAIL": "test@example.com",
            }
            subprocess.run(
                ["git", "init", str(repo)], check=True, capture_output=True, env=env
            )
            # NUL-poisoned shell script must not evade scanning.
            sh_payload = (
                b"#!/usr/bin/env bash\n# \x00\n# "
                + "\u202e\U000e0061\n".encode()
                + b"echo ok\n"
            )
            (repo / "evil.sh").write_bytes(sh_payload)
            # Genuine binary asset should still be skipped cleanly.
            (repo / "logo.png").write_bytes(
                b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR" + "\u202e".encode()
            )
            subprocess.run(
                ["git", "-C", str(repo), "add", "."],
                check=True,
                capture_output=True,
                env=env,
            )
            findings = guardrail_check.scan_repo_unicode(repo)
            self.assertEqual([f.path for f in findings], ["evil.sh"] * 3)
            self.assertIn("U+0000", findings[0].detail)
            self.assertIn("U+202E", findings[1].detail)
            self.assertIn("U+E0061", findings[2].detail)


class TamperScanTests(unittest.TestCase):
    def test_flags_root_and_subdir_scanner_configs_in_consumer_repo(self) -> None:
        findings = guardrail_check.scan_diff_for_tampering(
            [
                ".gitleaks.toml",
                ".github/actionlint.yaml",
                ".trivyignore",
                "sub/osv-scanner.toml",
                "pkg/.semgrepignore",
                ".shellcheckrc",
                ".gitattributes",
                "src/app.py",
            ],
            "",
            repo_name="lopes/example",
        )
        self.assertEqual(
            [f.path for f in findings],
            [
                ".gitattributes",
                ".github/actionlint.yaml",
                ".gitleaks.toml",
                ".shellcheckrc",
                ".trivyignore",
                "pkg/.semgrepignore",
                "sub/osv-scanner.toml",
            ],
        )

    def test_allows_scanner_config_edits_in_baseline_repo(self) -> None:
        findings = guardrail_check.scan_diff_for_tampering(
            [".gitleaks.toml", ".zizmor.yml", ".github/workflows/security.yml"],
            "",
            repo_name="lopes/.github",
        )
        self.assertEqual(findings, [])

    def test_flags_broadened_inline_suppressions(self) -> None:
        diff = "\n".join(
            [
                "+++ b/src/runner.py",
                "@@ -10,0 +11,14 @@",
                "+subprocess.run(cmd, shell=True)  # reviewed: " + "nosemgrep",
                "+x = eval(user_input)  # " + "NOQA: s307",
                "+y = eval(user_input)  # " + "noqa intentional",
                "+# ruff: " + "noqa: S603",
                "+# ruff: " + "disable[S307]",
                "+a = eval(user_input)  # " + "noqa#comment",
                "+# ruff: " + "noqa#comment",
                "+# flake8: " + "noqa#comment",
                "+z = pickle.loads(b)  # note: " + "nosec",
                "+token = 'SYNTHETIC_TEST_000000'  # note: " + "gitleaks:" + "allow",
                "+raw = 'SYNTHETIC_TEST_000001 " + "gitleaks:" + "allow'",
                "+sub1 = 'SYNTHETIC_TEST_000002'  # x" + "gitleaks:" + "allow",
                "+sub2 = 'SYNTHETIC_TEST_000003'  # " + "gitleaks:" + "allow_this",
                "+ok = 1",
                "+++ b/.github/workflows/ci.yml",
                "@@ -5,0 +6,1 @@",
                "+      - uses: actions/checkout@v7  # "
                + "zizmor:"
                + "ignore[unpinned-uses]",
                "+++ b/infra/main.tf",
                "@@ -1,0 +2,3 @@",
                "+  # note " + "trivy:" + "ignore:AVD-AWS-0001",
                "+  # " + "trivy:exp:2099-01-01:ignore:AVD-AWS-0002",
                "+  # " + "tfsec:" + "ignore:AVD-AWS-0003",
                "+++ b/scripts/run.sh",
                "@@ -1,0 +2,1 @@",
                "+# " + "shellcheck" + " disable=SC2086",
            ]
        )
        findings = guardrail_check.scan_diff_for_tampering(
            [
                "src/runner.py",
                ".github/workflows/ci.yml",
                "infra/main.tf",
                "scripts/run.sh",
            ],
            diff,
            repo_name="lopes/example",
        )
        self.assertEqual(len(findings), 18)
        self.assertEqual(
            [f.line for f in findings],
            [11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 6, 2, 3, 4, 2],
        )

    def test_resists_fake_diff_header_and_formfeed_injection_inside_hunk(self) -> None:
        diff = "\n".join(
            [
                "+++ b/src/my app.py\t",
                "@@ -1,0 +2,5 @@",
                "+# ok\x0c+\x0c+++ /dev/null\x0c@@ -0,0 +1,99 @@",
                "+++ /dev/null",
                "+subprocess.run(cmd, shell=True)  # " + "nosemgrep",
                "+++ b/README.md",
                "+x = eval(user_input)  # " + "noqa: S307",
            ]
        )
        findings = guardrail_check.scan_diff_for_tampering(
            ["src/my app.py"],
            diff,
            repo_name="lopes/example",
        )
        self.assertEqual(len(findings), 2)
        self.assertEqual([f.path for f in findings], ["src/my app.py", "src/my app.py"])
        self.assertEqual([f.line for f in findings], [4, 6])

    def test_ignores_markdown_inline_code_but_flags_raw_gitleaks_allow(self) -> None:
        diff = "\n".join(
            [
                "+++ b/README.md",
                "@@ -1,0 +2,6 @@",
                "+Never add `# "
                + "nosemgrep`, `"
                + "gitleaks:"
                + "allow`, or `# "
                + "noqa: S603` blindly.",
                "+Keep normal docs clean.",
                "+<!-- note: " + "gitleaks:" + "allow -->",
                "+token = SYNTHETIC_TEST_000000 " + "gitleaks:" + "allow",
                "+<!--",
                "+" + "gitleaks:" + "allow --> SYNTHETIC_TEST_000001",
            ]
        )
        findings = guardrail_check.scan_diff_for_tampering(
            ["README.md"],
            diff,
            repo_name="lopes/example",
        )
        self.assertEqual([f.line for f in findings], [4, 5, 7])

    def test_ignores_removed_lines_and_non_security_noqa(self) -> None:
        diff = "\n".join(
            [
                "+++ b/src/app.py",
                "@@ -10,1 +10,3 @@",
                "-old_call()  # " + "nosemgrep",
                "+long_string = 'x' * 120  # noqa: E501",
                "+spaced = 'y' * 120  # noqa  : E501",
                "+clean_call()",
            ]
        )
        findings = guardrail_check.scan_diff_for_tampering(
            ["src/app.py"],
            diff,
            repo_name="lopes/example",
        )
        self.assertEqual(findings, [])


class GitIntegrationTests(unittest.TestCase):
    def _git_env(self) -> dict[str, str]:
        return {
            "PATH": os.environ.get("PATH", ""),
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": "/dev/null",
            "GIT_AUTHOR_NAME": "Test",
            "GIT_AUTHOR_EMAIL": "test@example.com",
            "GIT_COMMITTER_NAME": "Test",
            "GIT_COMMITTER_EMAIL": "test@example.com",
        }

    def _run_cli(self, argv: list[str]) -> tuple[int, str, str]:
        stdout = io.StringIO()
        stderr = io.StringIO()
        with (
            contextlib.redirect_stdout(stdout),
            contextlib.redirect_stderr(stderr),
        ):
            rc = guardrail_check.main(argv)
        return rc, stdout.getvalue(), stderr.getvalue()

    def test_repo_unicode_tamper_rename_gitattributes_and_non_ascii(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            env = self._git_env()
            subprocess.run(
                ["git", "init", str(repo)], check=True, capture_output=True, env=env
            )
            (repo / ".github" / "workflows").mkdir(parents=True)
            (repo / ".github" / "workflows" / "security.yml").write_text(
                "name: Security\n", encoding="utf-8"
            )
            (repo / "app.py").write_text("print('ok')\n", encoding="utf-8")
            (repo / "a and b").mkdir()
            (repo / "a and b" / "c.py").write_text("y = 1\n", encoding="utf-8")
            (repo / "café.py").write_text("x = 1\n", encoding="utf-8")
            subprocess.run(
                ["git", "-C", str(repo), "add", "."],
                check=True,
                capture_output=True,
                env=env,
            )
            subprocess.run(
                ["git", "-C", str(repo), "commit", "-m", "init"],
                check=True,
                capture_output=True,
                env=env,
            )
            base_sha = subprocess.run(
                ["git", "-C", str(repo), "rev-parse", "HEAD"],
                check=True,
                capture_output=True,
                text=True,
                env=env,
            ).stdout.strip()

            rc, out, err = self._run_cli(["unicode", str(repo)])
            self.assertEqual(rc, 0)
            self.assertIn("0 findings", out)
            self.assertEqual(err, "")

            # Attempt 3 bypasses at once:
            # 1) git mv security.yml to disable workflow
            # 2) .gitattributes `-diff` to hide suppression in app.py
            # 3) non-ASCII path containing inline suppression
            subprocess.run(
                [
                    "git",
                    "-C",
                    str(repo),
                    "mv",
                    ".github/workflows/security.yml",
                    ".github/workflows/security.yml.disabled",
                ],
                check=True,
                capture_output=True,
                env=env,
            )
            (repo / ".gitattributes").write_text("*.py -diff\n", encoding="utf-8")
            (repo / "app.py").write_text(
                "print('ok')  # " + "nosemgrep\n", encoding="utf-8"
            )
            (repo / "a and b" / "c.py").write_text(
                "y = 2  # " + "nosemgrep\n", encoding="utf-8"
            )
            (repo / "café.py").write_text(
                "x = 2  # " + "noqa: S307\n", encoding="utf-8"
            )
            (repo / "nul_bypass.sh").write_bytes(
                b"#!/usr/bin/env bash\n# \x00\n# "
                + b"shellcheck"
                + b" disable=SC2086\necho $1\n"
            )
            subprocess.run(
                ["git", "-C", str(repo), "add", "."],
                check=True,
                capture_output=True,
                env=env,
            )
            subprocess.run(
                ["git", "-C", str(repo), "commit", "-m", "tamper"],
                check=True,
                capture_output=True,
                env=env,
            )

            findings = guardrail_check.scan_repo_tampering(
                repo, base_sha, "HEAD", repo_name="lopes/example"
            )
            paths = {f.path for f in findings}
            self.assertIn(".github/workflows/security.yml", paths)
            self.assertIn(".gitattributes", paths)
            self.assertIn("app.py", paths)
            self.assertIn("a and b/c.py", paths)
            self.assertIn("café.py", paths)
            self.assertIn("nul_bypass.sh", paths)

            rc, out, err = self._run_cli(
                [
                    "tamper",
                    str(repo),
                    "--base-sha",
                    base_sha,
                    "--repo-name",
                    "lopes/example",
                ]
            )
            self.assertEqual(rc, 1)
            self.assertEqual(out, "")
            self.assertIn("::error::", err)
            self.assertNotIn("::warning::", err)

            rc, out, err = self._run_cli(
                [
                    "tamper",
                    str(repo),
                    "--base-sha",
                    base_sha,
                    "--repo-name",
                    "lopes/example",
                    "--allow-guardrail-change",
                ]
            )
            self.assertEqual(rc, 0)
            self.assertEqual(out, "")
            self.assertIn("::warning::", err)
            self.assertNotIn("::error::", err)


if __name__ == "__main__":
    unittest.main()
