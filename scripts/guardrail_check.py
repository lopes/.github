#!/usr/bin/env python3
"""Deterministic CI guardrails for invisible Unicode and suppression tampering.

Standard-library only so it runs directly on GitHub-hosted runners with zero installs.
"""

from __future__ import annotations

import argparse
import re
import subprocess
import sys
import unicodedata
from dataclasses import dataclass
from pathlib import Path

BASELINE_REPO = "lopes/.github"
ALLOW_LABEL = "allow-guardrail-change"

# Always forbidden: Trojan Source bidi controls, stealth zero-width/format chars,
# Unicode Tags (U+E0000..U+E007F), and Variation Selectors Supplement
# (U+E0100..U+E01EF) used for invisible prompt/payload smuggling.
ALWAYS_FORBIDDEN_CODEPOINTS: frozenset[int] = frozenset(
    {
        0x061C,  # ARABIC LETTER MARK
        0x200B,  # ZERO WIDTH SPACE
        0x200E,  # LEFT-TO-RIGHT MARK
        0x200F,  # RIGHT-TO-LEFT MARK
        0x202A,  # LEFT-TO-RIGHT EMBEDDING
        0x202B,  # RIGHT-TO-LEFT EMBEDDING
        0x202C,  # POP DIRECTIONAL FORMATTING
        0x202D,  # LEFT-TO-RIGHT OVERRIDE
        0x202E,  # RIGHT-TO-LEFT OVERRIDE
        0x2060,  # WORD JOINER
        0x2066,  # LEFT-TO-RIGHT ISOLATE
        0x2067,  # RIGHT-TO-LEFT ISOLATE
        0x2068,  # FIRST STRONG ISOLATE
        0x2069,  # POP DIRECTIONAL ISOLATE
    }
)

# Zero-width joiners are forbidden unless adjacent to an emoji codepoint
# (avoids false positives on composite emojis while blocking stealth joins).
JOINER_CODEPOINTS: frozenset[int] = frozenset({0x200C, 0x200D})

# Exact-path guardrail/scanner configuration files at repo root or .github/.
GUARDRAIL_CONFIG_PATHS: frozenset[str] = frozenset(
    {
        ".gitleaks.toml",
        ".gitleaksignore",
        ".zizmor.yml",
        ".zizmor.yaml",
        "zizmor.yml",
        "zizmor.yaml",
        ".github/zizmor.yml",
        ".github/zizmor.yaml",
        ".github/actionlint.yml",
        ".github/actionlint.yaml",
        ".github/workflows/security.yml",
        ".github/workflows/security.yaml",
    }
)

# Scanner/diff config files auto-discovered in subdirectories by upstream tools.
GUARDRAIL_CONFIG_BASENAMES: frozenset[str] = frozenset(
    {
        "osv-scanner.toml",
        ".semgrepignore",
        ".opengrepignore",
        ".shellcheckrc",
        "shellcheckrc",
        ".trivyignore",
        ".trivyignore.yaml",
        ".trivyignore.yml",
        "trivy.yaml",
        ".gitattributes",
    }
)

# Inline suppression regexes aligned with upstream scanner parsers.
COMMENT_ANY = r"(?:#|//|/\*|<!--)[^\n]*"

# Gitleaks matches `gitleaks:allow` as a plain substring (no word boundaries).
# In Markdown files, strip inline backtick code spans first so documentation
# referencing `gitleaks:allow` does not false-positive while bare or comment
# directives are still caught.
GITLEAKS_ALLOW_RE = re.compile(r"gitleaks:allow", re.IGNORECASE)
INLINE_CODE_SPAN_RE = re.compile(r"(`+)[^`\n]+?\1")

# Source, config, and doc extensions/basenames that must never silently evade
# scanning via an embedded NUL byte (e.g., `# \x00` inside a Bash script).
TEXT_LIKE_EXTENSIONS: frozenset[str] = frozenset(
    {
        ".bash",
        ".cfg",
        ".cjs",
        ".css",
        ".env",
        ".go",
        ".hcl",
        ".html",
        ".ini",
        ".js",
        ".json",
        ".jsx",
        ".markdown",
        ".md",
        ".mjs",
        ".py",
        ".rs",
        ".sh",
        ".sql",
        ".tf",
        ".tfvars",
        ".toml",
        ".ts",
        ".tsx",
        ".txt",
        ".xml",
        ".yaml",
        ".yml",
        ".zsh",
    }
)
TEXT_LIKE_BASENAMES: frozenset[str] = frozenset(
    {
        "Containerfile",
        "Dockerfile",
        "Makefile",
        ".gitattributes",
        ".gitignore",
        ".gitleaksignore",
        ".opengrepignore",
        ".semgrepignore",
        ".shellcheckrc",
        ".trivyignore",
        "shellcheckrc",
    }
)

CODE_SUPPRESSION_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "opengrep/semgrep suppression",
        re.compile(COMMENT_ANY + r"\bno(?:semgrep|opengrep|sem)\b", re.IGNORECASE),
    ),
    (
        "zizmor ignore directive",
        re.compile(r"#[^\n]*\bzizmor\s*:\s*ignore\b", re.IGNORECASE),
    ),
    (
        "trivy/tfsec ignore directive",
        re.compile(r"\b(?:trivy|tfsec):[^\s]*ignore\b", re.IGNORECASE),
    ),
    (
        "ruff/flake8 security or blanket noqa suppression",
        re.compile(
            r"#\s*(?:(?:ruff|flake8)\s*:\s*)?noqa"
            r"(?:\s*(?:$|#)|\s+(?!\s*:)|\s*:\s*(?:[A-Z0-9_,\s]*\b)?S\d+\b)",
            re.IGNORECASE,
        ),
    ),
    (
        "ruff block disable suppression",
        re.compile(r"#\s*ruff\s*:\s*disable\b", re.IGNORECASE),
    ),
    (
        "bandit nosec suppression",
        re.compile(r"#[^\n]*\bnosec\b", re.IGNORECASE),
    ),
    (
        "shellcheck disable directive",
        re.compile(r"#[^\n]*\bshellcheck\b[^\n]*\bdisable=", re.IGNORECASE),
    ),
)

DIFF_FILE_RE = re.compile(r'^\+\+\+ (?:"b/(.+)"|b/([^\t]+))(?:\t.*)?$')
DIFF_HUNK_RE = re.compile(r"^@@ -\d+(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")


@dataclass(frozen=True)
class Finding:
    """Single deterministic finding reported by a check."""

    path: str
    line: int
    detail: str

    def format_line(self) -> str:
        if self.line > 0:
            return f"{self.path}:{self.line}: {self.detail}"
        return f"{self.path}: {self.detail}"


def _is_emoji_adjacent(text: str, index: int) -> bool:
    """Return True if text[index] sits next to an emoji/symbol codepoint."""

    def _is_emoji_char(ch: str) -> bool:
        cp = ord(ch)
        return (
            0x2600 <= cp <= 0x27BF
            or 0x1F000 <= cp <= 0x1FAFF
            or cp in {0xFE0E, 0xFE0F, 0x20E3}
        )

    prev_ok = index > 0 and _is_emoji_char(text[index - 1])
    next_ok = index + 1 < len(text) and _is_emoji_char(text[index + 1])
    return prev_ok or next_ok


def scan_text_for_hidden_unicode(path: str, text: str) -> list[Finding]:
    """Scan UTF-8 text for forbidden invisible, bidi, or tag Unicode characters."""
    findings: list[Finding] = []
    line_num = 1
    col_num = 1

    for idx, ch in enumerate(text):
        cp = ord(ch)
        if ch == "\n":
            line_num += 1
            col_num = 1
            continue

        flagged = (
            cp == 0x0000
            or cp in ALWAYS_FORBIDDEN_CODEPOINTS
            or 0xE0000 <= cp <= 0xE007F
            or 0xE0100 <= cp <= 0xE01EF
            or (cp == 0xFEFF and idx > 0)
            or (cp in JOINER_CODEPOINTS and not _is_emoji_adjacent(text, idx))
        )

        if flagged:
            name = "NUL" if cp == 0x0000 else unicodedata.name(ch, "UNNAMED")
            detail = f"col {col_num}: forbidden invisible/bidi char U+{cp:04X} ({name})"
            findings.append(Finding(path=path, line=line_num, detail=detail))
        col_num += 1

    return findings


def _is_text_like(rel_path: str, data: bytes) -> bool:
    """Return True if path or shebang indicates a text source/config/doc file."""
    path = Path(rel_path)
    if path.suffix.lower() in TEXT_LIKE_EXTENSIONS or path.name in TEXT_LIKE_BASENAMES:
        return True
    return data.startswith(b"#!")


def _git(repo: Path, args: list[str]) -> bytes:
    proc = subprocess.run(
        ["git", "-C", str(repo), "-c", "core.quotePath=false", *args],
        capture_output=True,
        check=True,
    )
    return proc.stdout


def scan_repo_unicode(repo: Path) -> list[Finding]:
    """Scan all git-tracked UTF-8 text files in repo for hidden Unicode."""
    raw = _git(repo, ["ls-files", "-z"])
    rel_paths = [
        p.decode("utf-8", errors="surrogateescape") for p in raw.split(b"\x00") if p
    ]

    findings: list[Finding] = []
    for rel in rel_paths:
        full_path = repo / rel
        if not full_path.is_file() or full_path.is_symlink():
            continue
        data = full_path.read_bytes()
        if b"\x00" in data[:8192] and not _is_text_like(rel, data):
            continue
        text = data.decode("utf-8", errors="replace")
        findings.extend(scan_text_for_hidden_unicode(rel, text))
    return findings


def _is_markdown(path: str) -> bool:
    return path.lower().endswith((".md", ".markdown"))


def _unescape_git_quoted(raw: str) -> str:
    """Decode git C-style quoted path escapes when diff was generated externally."""
    out = bytearray()
    idx = 0
    length = len(raw)
    escapes = {
        "a": 7,
        "b": 8,
        "f": 12,
        "n": 10,
        "r": 13,
        "t": 9,
        "v": 11,
        "\\": ord("\\"),
        '"': ord('"'),
    }
    while idx < length:
        ch = raw[idx]
        if ch == "\\" and idx + 1 < length:
            nxt = raw[idx + 1]
            if nxt in escapes:
                out.append(escapes[nxt])
                idx += 2
                continue
            if (
                idx + 3 < length
                and raw[idx + 1] in "01234567"
                and raw[idx + 2] in "01234567"
                and raw[idx + 3] in "01234567"
            ):
                out.append(int(raw[idx + 1 : idx + 4], 8))
                idx += 4
                continue
        out.extend(ch.encode("utf-8"))
        idx += 1
    return out.decode("utf-8", errors="replace")


def _extract_diff_path(match: re.Match[str]) -> str:
    quoted, plain = match.group(1), match.group(2)
    return _unescape_git_quoted(quoted) if quoted is not None else plain


def _is_guardrail_config(rel: str) -> bool:
    return rel in GUARDRAIL_CONFIG_PATHS or Path(rel).name in GUARDRAIL_CONFIG_BASENAMES


def scan_diff_for_tampering(
    changed_files: list[str],
    unified_diff: str,
    *,
    repo_name: str = "",
) -> list[Finding]:
    """Detect guardrail config modifications and newly added inline suppressions."""
    findings: list[Finding] = []
    is_baseline_repo = repo_name == BASELINE_REPO

    if not is_baseline_repo:
        for rel in sorted(set(changed_files)):
            if _is_guardrail_config(rel):
                findings.append(
                    Finding(
                        path=rel,
                        line=0,
                        detail="modified scanner or security guardrail config file",
                    )
                )

    current_file: str | None = None
    current_line = 0
    remaining_removed = 0
    remaining_added = 0

    for raw_line in unified_diff.split("\n"):
        in_hunk = remaining_removed > 0 or remaining_added > 0
        if not in_hunk:
            if raw_line.startswith("diff --git "):
                current_file = None
                current_line = 0
                continue
            file_match = DIFF_FILE_RE.match(raw_line)
            if file_match:
                current_file = _extract_diff_path(file_match)
                current_line = 0
                continue
            if raw_line.startswith("+++ /dev/null"):
                current_file = None
                continue
            hunk_match = DIFF_HUNK_RE.match(raw_line)
            if hunk_match:
                rem_str, start_str, add_str = hunk_match.groups()
                remaining_removed = int(rem_str) if rem_str is not None else 1
                current_line = int(start_str)
                remaining_added = int(add_str) if add_str is not None else 1
                continue
            continue

        if raw_line.startswith("\\"):
            continue
        if raw_line.startswith("-"):
            remaining_removed = max(0, remaining_removed - 1)
            continue
        if raw_line.startswith(" "):
            remaining_removed = max(0, remaining_removed - 1)
            remaining_added = max(0, remaining_added - 1)
            current_line += 1
            continue
        if not raw_line.startswith("+"):
            continue

        remaining_added = max(0, remaining_added - 1)
        added_text = raw_line[1:]
        line_no = current_line
        current_line += 1

        if current_file is None:
            continue
        if is_baseline_repo and current_file in {
            "scripts/guardrail_check.py",
            "tests/test_guardrail_check.py",
        }:
            continue

        is_md = _is_markdown(current_file)
        gitleaks_target = (
            INLINE_CODE_SPAN_RE.sub("", added_text) if is_md else added_text
        )
        if GITLEAKS_ALLOW_RE.search(gitleaks_target):
            findings.append(
                Finding(
                    path=current_file,
                    line=line_no,
                    detail="added inline gitleaks:allow suppression",
                )
            )

        if is_md:
            continue

        for label, pattern in CODE_SUPPRESSION_PATTERNS:
            if pattern.search(added_text):
                findings.append(
                    Finding(
                        path=current_file,
                        line=line_no,
                        detail=f"added inline {label}",
                    )
                )

    return findings


def _is_non_binary_at_rev(repo: Path, rev: str, rel_path: str) -> bool:
    try:
        blob = _git(repo, ["show", f"{rev}:{rel_path}"])
    except subprocess.CalledProcessError:
        return False
    return b"\x00" not in blob[:8192] or _is_text_like(rel_path, blob)


def scan_repo_tampering(
    repo: Path,
    base_sha: str,
    head_sha: str,
    *,
    repo_name: str = "",
) -> list[Finding]:
    """Run git diff against base_sha...head_sha and check for guardrail tampering."""
    diff_flags = [
        "--no-renames",
        "--no-ext-diff",
        "--no-textconv",
        "--src-prefix=a/",
        "--dst-prefix=b/",
    ]
    rev_range = f"{base_sha}...{head_sha}"
    try:
        names_raw = _git(repo, ["diff", "--name-only", "--no-renames", "-z", rev_range])
        numstat_raw = _git(repo, ["diff", "--numstat", "--no-renames", "-z", rev_range])
        diff_raw = _git(
            repo,
            ["diff", "--unified=0", "--no-color", *diff_flags, rev_range],
        )
    except subprocess.CalledProcessError:
        rev_range = f"{base_sha}..{head_sha}"
        names_raw = _git(repo, ["diff", "--name-only", "--no-renames", "-z", rev_range])
        numstat_raw = _git(repo, ["diff", "--numstat", "--no-renames", "-z", rev_range])
        diff_raw = _git(
            repo,
            ["diff", "--unified=0", "--no-color", *diff_flags, rev_range],
        )

    changed_files = [
        p.decode("utf-8", errors="replace") for p in names_raw.split(b"\x00") if p
    ]
    unified_diff = diff_raw.decode("utf-8", errors="replace")

    # Defeat .gitattributes `-diff` / `binary` hiding text suppressions: discover
    # binary-reported paths via NUL-delimited `--numstat` (`-\t-\t<path>`) and
    # re-diff with `--text` whenever the blob at head_sha has no NUL bytes.
    extra_diffs: list[str] = []
    for entry in numstat_raw.split(b"\x00"):
        if not entry.startswith(b"-\t-\t"):
            continue
        rel = entry[4:].decode("utf-8", errors="replace")
        if rel and _is_non_binary_at_rev(repo, head_sha, rel):
            text_diff = _git(
                repo,
                [
                    "diff",
                    "--text",
                    "--unified=0",
                    "--no-color",
                    *diff_flags,
                    rev_range,
                    "--",
                    rel,
                ],
            )
            extra_diffs.append(text_diff.decode("utf-8", errors="replace"))

    if extra_diffs:
        unified_diff = unified_diff + "\n" + "\n".join(extra_diffs)

    return scan_diff_for_tampering(changed_files, unified_diff, repo_name=repo_name)


def _emit(findings: list[Finding], *, warn_only: bool, headline: str) -> int:
    if not findings:
        print(f"OK: {headline} (0 findings)")
        return 0

    level = "warning" if warn_only else "error"
    for item in findings:
        print(f"::{level}::{item.format_line()}", file=sys.stderr)

    if warn_only:
        print(
            f"::warning::{headline}: {len(findings)} guardrail change(s) "
            f"explicitly allowed via '{ALLOW_LABEL}' label.",
            file=sys.stderr,
        )
        return 0

    print(
        f"::error::{headline}: {len(findings)} finding(s). "
        "Review every change carefully; if intentional, add the "
        f"'{ALLOW_LABEL}' PR label and re-run.",
        file=sys.stderr,
    )
    return 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest="command", required=True)

    uni = subparsers.add_parser(
        "unicode", help="Scan tracked files for invisible/bidi Unicode"
    )
    uni.add_argument("repo", type=Path, help="Path to git repository")

    tamper = subparsers.add_parser(
        "tamper", help="Scan PR diff for guardrail or suppression tampering"
    )
    tamper.add_argument("repo", type=Path, help="Path to git repository")
    tamper.add_argument("--base-sha", required=True, help="PR base commit SHA")
    tamper.add_argument(
        "--head-sha", default="HEAD", help="PR head ref or SHA (default: HEAD)"
    )
    tamper.add_argument(
        "--repo-name", default="", help="GitHub repository slug (owner/repo)"
    )
    tamper.add_argument(
        "--allow-guardrail-change",
        action="store_true",
        help="Downgrade tamper findings to warnings (explicit human PR label)",
    )

    args = parser.parse_args(argv)

    if args.command == "unicode":
        findings = scan_repo_unicode(args.repo)
        if not findings:
            print("OK: invisible Unicode & bidi check (0 findings)")
            return 0
        for item in findings:
            print(f"::error::{item.format_line()}", file=sys.stderr)
        print(
            f"::error::Found {len(findings)} forbidden invisible/bidi "
            "Unicode character(s).",
            file=sys.stderr,
        )
        return 1

    if args.command == "tamper":
        findings = scan_repo_tampering(
            args.repo,
            args.base_sha,
            args.head_sha,
            repo_name=args.repo_name,
        )
        return _emit(
            findings,
            warn_only=bool(args.allow_guardrail_change),
            headline="guardrail & suppression tamper check",
        )

    return 2


if __name__ == "__main__":
    raise SystemExit(main())
