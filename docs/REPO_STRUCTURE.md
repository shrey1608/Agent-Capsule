# TracerYX Repository Structure

This repository is intentionally slimmed to the TracerYX pilot product path.

## Kept

- `agent-capsule-console/`: Next.js runtime, dashboard, API routes, OTLP ingest, evidence packet signing, reviewer links, CLI verifier, latency measurement, Playwright tests, Dockerfile, and sidecar deployment templates.
- `docs/`: pilot setup, cloud reference architecture, onboarding, sidecar deployment, packet specification, threat model, security review, latency report, and pilot legal/acceptance starting points.
- `scripts/traceryx-release-audit.py`: focused documentation and file-layout audit for the slim TracerYX repo.
- `ci/check-traceryx.sh`: full slim release gate.
- `.github/`: pull request template, issue templates, Dependabot, CI, and security workflow.

## Removed

The legacy SDK, CLI, local API, conformance fixtures, review-packet batch tooling, return-package tooling, and procurement-packet machinery were removed from this branch. They are not required for the TracerYX pilot sidecar path:

```text
partner agent or collector -> TracerYX sidecar -> signed packet and reviewer workflow
```

The supported pilot integrations now live in TracerYX directly:

- OTLP/JSON ingest.
- Inline boundary integration.
- Native provider-backed run path.
- Offline packet verification.
- Reviewer packet and external review links.

The cloud deployability reference lives in `docs/TRACERYX_CLOUD_ARCHITECTURE.md` with the renderable Mermaid source in `docs/TRACERYX_CLOUD_ARCHITECTURE.mmd` and a checked-in SVG at `docs/TRACERYX_CLOUD_ARCHITECTURE.svg`.
