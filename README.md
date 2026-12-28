# .github

Shared GitHub Actions reusable security workflows, canonical `.gitleaks.toml` and `.zizmor.yml` baselines, deterministic anti-tamper guardrails, and default community health files for `github.com/lopes` repositories.

## What Lives Here

- **[`.github/workflows/security.yml`](.github/workflows/security.yml)** — Reusable workflow (`workflow_call`, `permissions: contents: read`) executing four hardened jobs across all repository paths (including `tests/`), with **every third-party action pinned to a 40-char commit SHA**, **every scanner binary verified against a hardcoded SHA256 digest**, and **zero caller override inputs**:
  1. **`Secrets (gitleaks full history)`**:
     - **`gitleaks`** (`v8.30.1`) — Full git commit-history secret scan (`fetch-depth: 0`, `--redact`). Runs canonical [`.gitleaks.toml`](.gitleaks.toml) unconditionally so a consumer repository cannot weaken the baseline by dropping a permissive `.gitleaks.toml`; if a repo-local `.gitleaks.toml` exists, it runs additively as a second pass.
     - **[`scripts/guardrail_check.py`](scripts/guardrail_check.py)** — Standard-library Python gate scanning all git-tracked files for invisible Unicode / Trojan Source bidi / Unicode Tag (`U+E0000..U+E007F`) / Variation Selectors Supplement (`U+E0100..U+E01EF`) / embedded NUL-byte obfuscation, plus a PR diff check blocking newly added inline suppressions (`# nosemgrep`, `gitleaks:allow`, `zizmor: ignore`, `trivy:ignore`, `tfsec:ignore`, `# shellcheck disable=`, `# noqa` / `# noqa: S*` / `# ruff: disable`, `# nosec`) or edits to scanner/`.gitattributes` configs unless the PR carries the explicit human-applied **`allow-guardrail-change`** label.
  2. **`SAST (opengrep multi-language)`**:
     - **`opengrep`** (`v2.2.0`) — Cross-file (`--enable-interfile`) and intra-file (`--taint-intrafile`) SAST against `semgrep/semgrep-rules` pinned to commit `bcee624f7732fd29d7fea9a3256a4aa9d3a9bbe3`, covering `*/security` `ERROR` and `WARNING` vulnerability (`subcategory: vuln`) rules (filtering out low-confidence `audit` noise) for `python`, `go`, `rust`, `bash`, `javascript`, `typescript`, `terraform/lang`, `dockerfile`, `yaml/github-actions`, and `generic/secrets`.
     - **`shellcheck`** (`v0.12.0`) — Static analysis for all tracked POSIX/Bash scripts (`--norc --severity=warning`), closing the gap where `semgrep-rules` carries minimal Bash coverage while ignoring repo `.shellcheckrc` overrides.
  3. **`GitHub Actions Security (zizmor)`**:
     - **`zizmor`** (`v1.33.1`) — Workflow security auditor running canonical [`.zizmor.yml`](.zizmor.yml) unconditionally with **online audits enabled** (`GH_TOKEN: ${{ github.token }}` for `impostor-commit`, `ref-confusion`, `stale-action-refs`, and `known-vulnerable-actions`). Enforces full SHA pinning (`hash-pin`) on all third-party actions while allowing `ref-pin` for `lopes/.github/*`. Any repo-local zizmor config runs additively.
     - **`actionlint`** (`v1.7.12` + `shellcheck`, `-config-file /dev/null`) — Workflow syntax, expression type, runner label, and inline `run:` script validation, ignoring repo `.github/actionlint.y*ml` overrides (with a narrow ignore for `concurrency.queue` until upstream adds schema support).
  4. **`IaC & Supply Chain (trivy)`**:
     - **`osv-scanner`** (`v2.8.1`) — Recursive lockfile and manifest vulnerability + **`ossf/malicious-packages` (`MAL-*`)** malware scanner (`--allow-no-lockfiles`). Owns dependency scanning so unfixed zero-days and malicious packages are surfaced directly; any repo-local `osv-scanner.toml` waiver (`ignoreUntil`) is tamper-gated by `guardrail_check.py` behind the `allow-guardrail-change` label.
     - **`trivy`** (`v0.77.0`, direct SHA256-verified binary — no `trivy-action` wrapper) — IaC misconfiguration scanner (`--scanners misconfig --ignorefile "" --config "" --severity CRITICAL,HIGH --exit-code 1`) for Terraform, Ansible, Dockerfiles, Kubernetes, and GitHub Actions, immune to consumer `.trivyignore` or `trivy.yaml` overrides.
- **[`.gitleaks.toml`](.gitleaks.toml)** — Canonical secret-scanning ruleset extending Gitleaks defaults with explicit URL query-parameter credential detection (`?key=`, `?api_key=`, `?token=`, `?access_token=`, `?license_key=`, `?secret=`) and zero `tests/` exclusions.
- **[`.zizmor.yml`](.zizmor.yml)** — Canonical GitHub Actions baseline enforcing `"*": hash-pin` (40-char commit SHA pinning for all third-party actions) and `"lopes/.github/*": ref-pin` (permitting callers to reference `@main` for this account-owned baseline), with `artipacked` disabled to avoid noise on standard `actions/checkout` steps that do not upload artifacts.
- **[`scripts/guardrail_check.py`](scripts/guardrail_check.py)** & **[`tests/test_guardrail_check.py`](tests/test_guardrail_check.py)** — Zero-dependency Unicode obfuscation and PR guardrail-tamper gate plus unit tests.
- **[`SECURITY.md`](SECURITY.md)** — Account-wide default vulnerability disclosure policy inherited automatically by all public repositories under `github.com/lopes` unless overridden locally.

> [!IMPORTANT]
> **Key Architecture Choices**
> 1. **Direct verified binaries over third-party wrapper actions:** Following the March 2026 `aquasecurity/trivy-action` tag-hijack compromise (`CVE-2026-33634`), every scanner binary (`gitleaks`, `opengrep`, `shellcheck`, `zizmor`, `actionlint`, `osv-scanner`, `trivy`) is downloaded directly from its official release and verified against a hardcoded SHA256 digest. Only `actions/checkout` remains as a GitHub Action, pinned to a full commit SHA.
> 2. **Backwards-compatible least privilege & Ruleset stability:** The workflow preserves `permissions: contents: read` and the exact four job names required by account-wide branch rulesets (`Secrets (gitleaks full history)`, `SAST (opengrep multi-language)`, `GitHub Actions Security (zizmor)`, `IaC & Supply Chain (trivy)`), so all `@main` callers stay green without permission escalation or ruleset rewrites.
> 3. **Tamper-resistant defaults with an explicit human gate:** Canonical baseline configs always execute unconditionally, and PRs adding inline suppressions or modifying scanner configs fail unless a human explicitly applies the `allow-guardrail-change` PR label.

## Caller Usage

Add `.github/workflows/security.yml` to any repository:

```yaml
---
name: Security

on:
  pull_request:
    types: [opened, synchronize, reopened, labeled, unlabeled]
  push:
    branches: [main]
  schedule:
    - cron: "17 4 * * 1"

permissions:
  contents: read

jobs:
  security:
    uses: lopes/.github/.github/workflows/security.yml@main
```

### Approving an Intentional Suppression or Guardrail Edit

If a pull request legitimately needs an inline suppression (e.g., a reviewed `subprocess.run(..., shell=False)` false positive) or a scanner config update:

1. Inspect every flagged file and line in the `Check PR diff for guardrail and suppression tampering` step output.
2. Add the **`allow-guardrail-change`** label to the pull request and re-run the check.
