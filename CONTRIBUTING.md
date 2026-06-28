# Contributing

Thanks for contributing to Agent Capsule.

## Development Setup

Required for the primary path:

- Python 3.10 or newer is recommended. Source-checkout local review has best-effort Python 3.9 support for macOS system Python, but package installs target Python 3.10+.
- Node.js 20.9 or newer.

Recommended first check:

```bash
source ci/python-env.sh
bash ci/check-foundation.sh
```

Run the local product path:

```bash
bash scripts/start-local-review.sh -- <real-agent-command>
```

`scripts/start-local-review.sh` is the external founder/customer wrapper and requires a real agent command. `scripts/start-local-evaluation.sh` is the internal implementation used by local scripts. `scripts/start-source-checkout-example.sh` is developer-only validation for the bundled example and must not be used for founder/customer scoring.

## Component Checks

Run the narrowest relevant check before opening a pull request:

| Change area | Minimum check |
| --- | --- |
| Python SDK / CLI / policy | `bash ci/check-phase14.sh` |
| Console | `cd agent-capsule-console && npm run build && npm run test:ui` |
| TypeScript SDK | `cd sdk-typescript && npm run typecheck && npm test` |
| Schemas / fixtures | `bash ci/check-phase1.sh && bash ci/check-phase13.sh` |

## Privacy Rules

- Do not add raw prompts, documents, tool payload bodies, model outputs, secrets, API keys, user identifiers, or manifest signature values to tests, fixtures, logs, screenshots, or docs.
- If a test needs sensitive-looking data, construct it at runtime from parts instead of committing the full literal.
- Keep browser-visible payloads limited to safe metadata: IDs, timings, hashes, sizes, data classes, destinations, policy decisions, and redaction markers.
- Payload reveal must stay opt-in, local-only, and audited.

## Inbound Licensing

By contributing to Agent Capsule, you agree that your contribution is licensed under the repository's MIT license.

This project does not currently require a separate CLA. If a maintainer asks for signed-off commits, use the Developer Certificate of Origin convention by adding `Signed-off-by: Your Name <you@example.com>` to each commit message with `git commit -s`.

## Pull Request Checklist

Use `.github/PULL_REQUEST_TEMPLATE.md` when opening a pull request.

Include:

- What changed.
- Why it changed.
- Tests run.
- Any privacy, compatibility, or SDK-contract impact.
- Screenshots for console changes when layout changes.
- Changelog update when behavior, public commands, generated artifacts, or SDK contracts change.

## Issue Triage

Use the GitHub issue templates for public bugs, feature requests, and founder/customer evaluation blockers. Public issues must use safe metadata only. Send suspected vulnerabilities through `SECURITY.md`, not public issues.

## Review Expectations

Maintainers should reject changes that:

- Reintroduce old brand, lead-capture, staged workspace, or placeholder product copy.
- Make the console appear connected without a bridge.
- Mark first-review evidence ready without a real connected run, saved evidence package, policy patch, package hash verification, and customer report.
- Mark a release verification bundle ready without signed manifest, policy, CI, attestation, and verification evidence. Review evidence is not compliance certification or production authorization.
- Break shared conformance behavior across SDKs without a documented migration.
