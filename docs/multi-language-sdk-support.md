# Multi-Language SDK Support

Agent Capsule supports TypeScript, Java, Go, and Rust source SDKs for local customer evaluation. The goal is semantic parity with the Python SDK for policy decisions, safe trace metadata, encrypted local trace storage, and console evidence export.

## Shared Semantics

Every supported source SDK implements the same core behavior:

- Policy evaluation for `allow`, `allow_fields`, `redact`, `require_approval`, `block`, `warn`, and `not_evaluated`.
- Data class risk classification for the shared data-class vocabulary.
- Destination-aware model and tool wrappers or interceptors.
- Safe trace metadata with hashes, payload sizes, data classes, destinations, policy decisions, and redaction markers.
- Conformance against `fixtures/conformance/policy-decisions.json`.

Cross-language trace fixtures live in `fixtures/conformance/traces/` and are validated by `ci/validate-phase13.py`.

## TypeScript

Location: `sdk-typescript/`

Implemented surface:

- `AsyncLocalStorage` run context propagation.
- `wrapTool` and `wrapModel` wrappers.
- Zod transform helper for classified fields.
- Native Node test runner conformance tests.

Run:

```bash
cd sdk-typescript
npm ci
npm run typecheck
npm test
```

## Java

Location: `sdk-java/`

Implemented surface:

- Builder configuration.
- `@DataClass` annotation-based field classification.
- HTTP and model interceptors.
- Explicit async context propagation helper for executor boundaries.
- Plain `javac` conformance test entrypoint.

Run when a JDK is installed:

```bash
cd sdk-java
mkdir -p build/classes
find src/main/java src/test/java -name '*.java' | sort > build/sources.txt
javac -d build/classes @build/sources.txt
java -cp build/classes dev.agentcapsule.ConformanceTest
```

## Go

Location: `sdk-go/`

Implemented surface:

- `context.Context` run propagation.
- Explicit `WrapTool` and `WrapModel` functions.
- Struct tag classification with `capsule:"data_class"`.
- Shared fixture tests through Go's standard JSON tooling.

Run when Go is installed:

```bash
cd sdk-go
go test ./...
```

## Rust

Location: `sdk-rust/`

Implemented surface:

- `tracing` span integration around wrapped calls.
- Serde JSON classification.
- Async wrappers with Tokio compatibility tests.
- Shared fixture tests through `serde_json`.

Run when Cargo is installed:

```bash
cd sdk-rust
cargo test
```

## Phase Check

Run all available native checks plus cross-language fixture validation:

```bash
bash ci/check-phase13.sh
```

The script runs TypeScript tests in this repository, runs Java/Go/Rust native tests when their toolchains are installed, and always validates cross-language safe trace fixtures.

## Current Boundaries

- Java, Go, and Rust package publishing metadata is intentionally minimal; source-checkout integration is the supported path for local evaluation.
- Java redaction transforms are conservative; policy decisions and trace evidence are implemented, while richer object rewriting remains package-hardening work.
- Rust classification uses serde JSON values instead of a derive macro.
- Cross-language traces are safe metadata fixtures; they do not contain raw prompts, documents, model outputs, tool payloads, secrets, or user identifiers.
