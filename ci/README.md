# CI

This directory contains local and GitHub CI checks for Agent Capsule.

## Recommended Release Gate

Run the full product gate from the repository root:

```bash
bash ci/check-phase14.sh
```

That command exercises the foundation, schemas, Python SDK, encrypted trace store, CLI, policy engine, safe trace export, replay, console, local API bridge, Guard Mode, manifest build, CI integration, multi-language conformance fixtures, and release verification bundle path.

Run the static OSS security posture gate when changing repository metadata, docs, CI, package manifests, or handoff guidance:

```bash
python3 scripts/oss-security-posture-audit.py
```

The OSS security posture check validates MIT metadata, community files, support/security reporting language, lockfiles, `.gitignore` coverage for local traces and secrets, GitHub Actions read-only permissions, dependency-audit hooks, and high-confidence secret patterns in public docs. It is not a third-party security certification.

The GitHub security workflow also runs CodeQL for Python and TypeScript/JavaScript, dependency review on pull requests, OpenSSF Scorecard SARIF publication, `pip-audit`, and `bandit`. Dependabot is configured for GitHub Actions, npm workspaces, Python packages, Go modules, and Rust crates.

For founder/customer handoff with a real local agent command, run:

```bash
bash scripts/enterprise-readiness-check.sh -- <real-agent-command>
```

Use the populated command from the generated handoff packet. That command runs the product gate plus the real-agent handoff gate and rejects bundled examples.

## Component Checks

| Area | Command |
| --- | --- |
| Repository foundation | `bash ci/check-foundation.sh` |
| Shared schemas and fixtures | `bash ci/check-phase1.sh` |
| Python observe mode | `bash ci/check-phase2.sh` |
| Encrypted trace store | `bash ci/check-phase3.sh` |
| CLI workflows | `bash ci/check-phase4.sh` |
| Policy engine and privacy map | `bash ci/check-phase5.sh` |
| Safe trace export | `bash ci/check-phase6.sh` |
| Replay | `bash ci/check-phase7.sh` |
| Console | `bash ci/check-phase8.sh` |
| Local API bridge | `bash ci/check-phase9.sh` |
| Guard Mode | `bash ci/check-phase10.sh` |
| Capsule manifest build | `bash ci/check-phase11.sh` |
| CI policy gates | `bash ci/check-phase12.sh` |
| Multi-language SDK conformance | `bash ci/check-phase13.sh` |
| Release verification bundle | `bash ci/check-phase14.sh` |

## External CI Examples

Copy-paste CI examples are available in `ci/examples/`:

- `github-actions-agent-capsule.yml`
- `gitlab-ci-agent-capsule.yml`
- `buildkite-agent-capsule.yml`

These examples run `capsule ci check` against policy and trace evidence so downstream repositories can block undeclared high-risk egress before merge.

## Privacy Baseline

CI checks must not print raw prompts, documents, tool payload bodies, model outputs, secrets, API keys, user identifiers, or manifest signature values. When adding tests, construct synthetic sensitive-looking values at runtime instead of committing them verbatim.
