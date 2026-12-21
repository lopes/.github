# .github

Shared GitHub Actions reusable security workflows, canonical `.gitleaks.toml` and `.zizmor.yml` baselines, and default community health files for `github.com/lopes` repositories.

## What Lives Here

- **[`.github/workflows/security.yml`](.github/workflows/security.yml)** — Reusable workflow (`workflow_call`) executing four open-source deterministic checks across all repository paths (including `tests/`):
  1. **`gitleaks`** (`v8.30.1`) — Full git commit-history secret scan (`fetch-depth: 0`, `--redact`). Uses the caller repository's `.gitleaks.toml` if present, or falls back to this repository's canonical [`.gitleaks.toml`](.gitleaks.toml).
  2. **`opengrep`** (`v1.33.1`) — Open-source multi-language static analysis (`python`, `bash`, `rust`, `terraform`, `yaml/github-actions`, `generic/secrets`) at `ERROR` severity.
  3. **`zizmor`** (`v1.32.0`) — Dedicated GitHub Actions workflow security auditor (template injection, excessive permissions, dangerous triggers, cache poisoning). Uses the caller repository's zizmor config (`.github/zizmor.yml`, `.zizmor.yml`, `zizmor.yml`, or `.yaml` variants) if present, or falls back to this repository's canonical [`.zizmor.yml`](.zizmor.yml).
  4. **`trivy`** (`aquasecurity/trivy-action` `v0.36.0`) — Filesystem dependency vulnerability (`CRITICAL,HIGH` with available fixes) and IaC misconfiguration scan (Terraform, Ansible, Dockerfiles, GitHub Actions, and lockfiles).
- **[`.github/workflows/cloudflare-drift.yml`](.github/workflows/cloudflare-drift.yml)** — Opt-in reusable workflow (`workflow_call`) invoking [`scripts/cloudflare-edge.py`](scripts/cloudflare-edge.py) (stdlib-only Python) to check Cloudflare DNS, zone settings, bot management, custom WAF ruleset, and Zero Trust Access drift against a caller repository's declarative `cloudflare.json` (tri-state exit codes `0` = clean, `1` = error, `2` = drift; comments on PRs or opens/updates a drift issue on scheduled runs).
- **[`scripts/cloudflare-edge.py`](scripts/cloudflare-edge.py)** — Standalone zero-dependency CLI (`audit`, `apply`) for local reconciliation, GraphQL traffic CSV folding, and live HTTP edge probes, backed by stdlib unit tests in [`tests/test_cloudflare_edge.py`](tests/test_cloudflare_edge.py).
- **[`.gitleaks.toml`](.gitleaks.toml)** — Canonical secret-scanning ruleset extending Gitleaks defaults with explicit URL query-parameter credential detection (`?key=`, `?api_key=`, `?token=`, `?access_token=`, `?license_key=`) and zero `tests/` exclusions.
- **[`.zizmor.yml`](.zizmor.yml)** — Canonical GitHub Actions static analysis baseline enforcing version reference pinning (`ref-pin`) while focusing audits on workflow security flaws (`--min-severity medium`, with `artipacked` disabled to avoid false positives on standard `actions/checkout` steps in caller workflows that do not upload workspace artifacts).
- **[`SECURITY.md`](SECURITY.md)** — Account-wide default vulnerability disclosure policy inherited automatically by all public repositories under `github.com/lopes` unless overridden locally.

> [!IMPORTANT]
> **Why maintain an account-owned `.github` repository instead of calling a third-party workflow?**
> 1. **Supply-chain containment:** Referencing an external vendor's `uses: org/repo/.github/workflows/...@main` across every public and private repository delegates runner execution and `GITHUB_TOKEN` access to a mutable third-party branch. Owning `lopes/.github` keeps version pinning (`gitleaks`, `opengrep`, `zizmor`, `trivy-action`, `actions/checkout`) under direct control while still pulling official upstream binaries and actions.
> 2. **Fast, focused execution (~25s vs. 5+ min):** Multi-linter suites (`super-linter`, `megalinter`) pull multi-gigabyte container images on every run and do not bundle `opengrep` or account-wide `.gitleaks.toml` inheritance.
> 3. **Single source of truth:** Updating a scanner version or adding a custom secret rule in `.gitleaks.toml` happens in one commit here rather than opening pull requests across every repository, and GitHub only inherits default community health files (`SECURITY.md`) from `<owner>/.github`.

## Caller Usage

Add `.github/workflows/security.yml` to any repository:

```yaml
---
name: Security

on:
  pull_request:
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

For repositories managing a Cloudflare zone via `.config/cloudflare/cloudflare.json`, opt into `.github/workflows/drift.yml`:

```yaml
---
name: Drift (Cloudflare Configuration Check)

on:
  pull_request:
    branches: [main]
    paths: [".config/cloudflare/cloudflare.json", ".github/workflows/drift.yml"]
  schedule:
    - cron: "0 9 1 * *"
  workflow_dispatch:

permissions:
  contents: read
  pull-requests: write
  issues: write

jobs:
  drift:
    uses: lopes/.github/.github/workflows/cloudflare-drift.yml@main
    with:
      config_path: ".config/cloudflare/cloudflare.json"
    secrets:
      CF_RO_TOKEN: ${{ secrets.CF_RO_TOKEN }}
      CF_ZONE_ID: ${{ secrets.CF_ZONE_ID }}
      CF_ACCOUNT_ID: ${{ secrets.CF_ACCOUNT_ID }}
```
