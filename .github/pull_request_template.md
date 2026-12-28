## Description
<!-- Provide a brief, high-level summary of your changes. Explain WHY rather than WHAT. -->

## Related Issue / Context
<!-- Link to issue, reference, or ticket (e.g. Closes #12) -->

## Type of Change
- [ ] Reusable Security Workflow (`.github/workflows/security.yml`)
- [ ] Canonical Scanner Baselines (`.gitleaks.toml`, `.zizmor.yml`)
- [ ] Guardrail Scripts & Tests (`scripts/`, `tests/`)
- [ ] Account-Wide Security Policy & Documentation (`SECURITY.md`, `README.md`, `.github/`)

## Quality Checklist
- [ ] Reusable workflow (`security.yml`) passes on this PR (`gitleaks`, `guardrail_check`, `opengrep`, `shellcheck`, `zizmor`, `actionlint`, `osv-scanner`, `trivy`).
- [ ] Every third-party action is pinned to a 40-char commit SHA (`hash-pin`), every downloaded binary has a verified SHA256 digest, and `semgrep-rules` is pinned to a commit SHA.
- [ ] Downstream impact across caller repositories (`lopes/*`) and branch rulesets reviewed.
- [ ] Commit follows [Scoped Commits](https://scopedcommits.com/) convention (`<scope>: <description>`).
