# Phase 8 Review

## Scope Reviewed

- Agent Capsule Console Next.js codebase.
- Fixture-backed local API bridge client.
- Ephemeral session token handling.
- Runs dashboard, timeline, data-flow graph, privacy map, review queue, policy decisions, safe trace export, replay comparison, manifest inspection, and local settings.
- Explicit local payload reveal confirmation.
- Browser tests for no plaintext on first render and desktop/mobile layout.

## Findings Fixed

- Added an npm PostCSS override so Next uses the patched PostCSS version and `npm audit` passes.
- Changed Playwright mobile checks to Chromium with a mobile viewport so CI uses one browser dependency.
- Tightened Playwright selectors to avoid ambiguous nav/header matches.
- Removed stale manifest-inspection wording from the CLI.

## Residual Risks

- Historical Phase 8 note: this phase used fixture data before the localhost API bridge existed. The current founder/customer path must use `bash scripts/start-local-review.sh -- <real-agent-command>` and a signed JWT bridge URL; fixture-backed source-checkout behavior is developer validation only.
- Historical Phase 8 note: payload reveal was only a confirmed UI state in this phase. Current bridge reveal endpoints are opt-in local-only controls and remain outside the primary customer evidence path.
- Replay fixtures were viewable in this phase but did not yet have a dedicated JSON schema.

## Verification

```bash
bash ci/check-phase8.sh
```
