# Agent Capsule Product Requirements

Status: current open-source product direction
Audience: founders, SDK developers, platform teams, and security reviewers

## Product Summary

Agent Capsule is a local-first SDK, CLI, policy engine, local review service, and console for turning real AI agent runs into privacy-safe review evidence.

The product helps a team answer four customer questions before an enterprise evaluation:

- What did the agent run?
- Which destinations and data classes were involved?
- Which policy controls applied?
- What evidence can be shared without exposing prompts, documents, outputs, tool payloads, secrets, or identifiers?

## Non-Negotiable Product Rules

- The primary experience must use real instrumented agent runs.
- The console must not silently fall back to staged workspace data.
- Raw payload sidecars stay local and encrypted by default.
- Browser and exported artifacts show safe metadata unless local reveal is explicitly enabled.
- Evaluation access uses a private review link backed by short-lived local JWT access and a loopback-only local review service, not hosted login.
- Customer-ready status requires real run evidence, scenario coverage, signed manifest evidence, and policy/CI proof.

## Core Users

- AI founders and CTOs selling agents into security-reviewed companies.
- SDK developers adding privacy-safe tracing to agent runtimes.
- Enterprise platform and security engineers reviewing data movement.
- Solutions engineers preparing customer verification packages.

## Product Surface

- `sdk-python/`: primary SDK for observe mode, guard mode, safe trace export, replay, and encrypted trace storage.
- `cli/`: local commands for initialization, instrumented runs, policy checks, manifest build, customer proof packages, and private review links.
- `local-api/`: local review service that enforces bearer JWT access to safe metadata endpoints.
- `agent-capsule-console/`: connected product console for review, scenario suite runs, evidence packages, customer return zips, and customer report state.
- `sdk-typescript/`, `sdk-go/`, `sdk-rust/`, `sdk-java/`: supported source SDKs aligned by shared conformance fixtures.

## Founder Evaluation Path

The preferred handoff is:

```bash
export AGENT_CAPSULE_CHECKOUT="$(pwd)"
cd "$COMPANY_AGENT_CHECKOUT"
bash "$AGENT_CAPSULE_CHECKOUT/scripts/start-local-review.sh" -- npm run agent
```

Use `npm run agent` only when it is the real one-shot command for that client app. The launcher records a real instrumented agent run, starts the console and local review service, then prints a private review link.

## Completion Bar

The repository is ready for serious evaluation when:

- A founder can clone the repository and reach the connected console from one command.
- The console clearly shows runtime connection state, current run IDs, destinations, data classes, policy findings, and evidence status.
- No product-facing surface uses old brand, lead-capture, staged report, or placeholder workspace language.
- Tests prove the console, local review service, CLI, SDK, and policy paths remain functional.
- Open-source files include MIT license, security reporting, contributing rules, and clear SDK boundaries.
