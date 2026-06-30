# TracerYX Repository Structure

This repository now has one primary product path: the TracerYX in-VPC sidecar and offline-verifiable evidence packet. Legacy Agent Capsule SDK and local-review modules remain only where they support real-agent instrumentation, customer-safe evidence generation, conformance fixtures, or CI gates.

## Product Runtime

- `agent-capsule-console/`: TracerYX runtime, dashboard viewer, sidecar container, OTLP ingest, policy boundary, signed packet generation, offline verifier, and Playwright tests.
- `agent-capsule-console/lib/traceryx/`: runtime domain code for policy, boundary enforcement, OpenAI-backed tool loop, OTLP conversion, evidence signing, reviewer packets, and file-backed pilot storage.
- `agent-capsule-console/deploy/sidecar/`: Docker Compose and Kubernetes sidecar templates for customer VPC pilots.
- `agent-capsule-console/bin/`: local verifier and latency measurement CLIs.

## Evidence And Policy Core

- `sdk-python/`, `policy-engine/`, `trace-store/`, `local-api/`, `cli/`: local real-agent instrumentation and evidence-generation path retained for customer agent review and compatibility with existing gates.
- `schemas/` and `fixtures/`: conformance fixtures for trace, policy, manifest, destination, and safe-trace validation.
- `sdk-typescript/`, `sdk-go/`, `sdk-java/`, `sdk-rust/`: cross-language instrumentation surfaces retained because they are documented integration paths and covered by conformance checks.

## Pilot Collateral

- `docs/TRACERYX_PACKET_SPEC.md`: signed packet schema and verifier expectations.
- `docs/TRACERYX_THREAT_MODEL.md`: honest tamper-evident software-attestation threat model.
- `docs/SIDECAR_DEPLOYMENT.md`: in-VPC sidecar deployment and latency measurement.
- `docs/PILOT_ONBOARDING.md`: customer pilot integration paths.
- `docs/SECURITY_REVIEW_PACKET.md`: concise security-review packet.
- `docs/PILOT_BAA_TEMPLATE.md`: counsel-review-required BAA starting point for regulated sidecar pilots.
- `docs/PILOT_ACCEPTANCE_PLAYBOOK.md`: audit reviewer and 90-day paid pilot operating plan.

## Removed From The Console Product Surface

- Legacy local-review console workspace UI.
- Old console API client/session-token domain helpers.
- Unused console JSON fixtures.
- Unused UI primitives not referenced by the TracerYX runtime.

## Generated Local Artifacts

The following are ignored and should not be committed: `.agent-capsule/`, `.traceryx-runtime/`, `.next/`, `node_modules/`, `build/`, `target/`, `test-results/`, `.pytest_cache/`, `__pycache__/`, and `*.tsbuildinfo`.
