# Agent Capsule Engineering Plan

This file records the current engineering direction for the open-source repository.

## Current Priority

Make the source-checkout product credible for founder and enterprise evaluator testing:

- One-command local evaluation.
- Signed JWT console access.
- Connected console with real run metadata.
- Privacy-safe trace and evidence artifacts.
- Clear open-source docs and MIT licensing.
- No old brand, lead-capture, staged workspace, or placeholder product copy.

## Engineering Invariants

- Raw prompts, documents, model outputs, tool payloads, secrets, and user identifiers stay local by default.
- Metadata endpoints must be safe to render in the browser.
- Payload reveal is opt-in, local-only, and audited.
- Policy decisions must be deterministic across supported SDKs.
- Python is the primary SDK path; other SDKs stay aligned through conformance fixtures.
- Customer proof generation must fail closed when manifest, policy, runtime, attestation, or secret-release evidence is missing.

## Workstreams

- SDKs: preserve schema and policy parity across languages.
- CLI: keep source-checkout commands usable without package registry setup.
- Local API: enforce bearer-token access and avoid plaintext payload display.
- Console: prioritize the connected review workflow over disconnected marketing surfaces.
- Docs: keep handoff steps short, current, and product-facing.

## Verification Bar

Before a release candidate:

- `bash ci/check-phase14.sh`
- `npm run build && npm run test:ui` in `agent-capsule-console/`
- Broad source scan for old brand, lead-capture, staged report, raw-looking payload, or obsolete command language.
- Browser inspection of the signed local console URL.
