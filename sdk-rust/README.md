# Rust SDK

Purpose: Rust instrumentation for safety-sensitive, high-performance, and edge agent runtimes.

Status: supported source SDK for local evaluation. APIs are available for founder/customer testing and conformance checks from this checkout.

Tooling:

- Rust stable
- Cargo
- rustfmt
- clippy
- cargo test

Implemented features:

- `tracing` integration
- Serde-based field classification
- Tokio compatibility
- Guard Mode redaction before wrapped calls
- Local encrypted trace-store metadata and payload sidecars
- Shared schema and Python bridge conformance tests

## First Wrapper

This example is shaped for `start-local-review.sh`: it creates a wrapped tool span, sets a `Destination`, and sends structured JSON fields so the local review validator sees non-empty observed data classes.

For production integration placement, one-shot service runners, framework adapter guidance, and policy patch workflow, see [../docs/real-agent-integration.md](../docs/real-agent-integration.md).

```rust
use agent_capsule::{Capsule, Defaults, Destination, Policy};
use serde_json::json;
use std::collections::BTreeMap;

#[tokio::main]
async fn main() {
    let policy = Policy {
        version: 1,
        agent: BTreeMap::from([("name".to_string(), "invoice-agent".to_string())]),
        destinations: BTreeMap::new(),
        defaults: Defaults {
            undeclared_high_risk_egress: "warn".to_string(),
            undeclared_destination: "warn".to_string(),
            secrets: "block".to_string(),
        },
    };
    let capsule = Capsule::new("observe", policy, "invoice-agent");
    capsule
        .run("invoice-review", || async {
            capsule
                .wrap_tool(
                    "billing.update_invoice",
                    Destination {
                        id: "billing_system".to_string(),
                        destination_type: "external_tool".to_string(),
                        domain: Some("billing.example.com".to_string()),
                        provider: "Billing".to_string(),
                        environment: "production".to_string(),
                        risk: "high".to_string(),
                    },
                    json!({
                        "account_id": "acct_123",
                        "email": "reviewer@example.invalid"
                    }),
                    |_payload| async { json!({"ok": true}) },
                )
                .await
                .unwrap();
        })
        .await;

    let trace = capsule.trace().unwrap();
    println!("{}", trace.run_id);
}
```

`Capsule` reads `AGENT_CAPSULE_TRACE_DIR`, so commands launched by `capsule run` or `scripts/start-local-review.sh` write the local trace store automatically. You can set `trace_dir` explicitly for manual runs:

```rust
let capsule = Capsule::new("observe", policy, "invoice-agent")
    .with_trace_dir(".agent-capsule/traces");
```

## Use From This Checkout

For this OSS evaluation release, point the evaluator app at this source checkout in `Cargo.toml`:

```toml
[dependencies]
agent-capsule = { path = "../Agent-Capsule/sdk-rust" }
serde_json = "1"
tokio = { version = "1", features = ["macros", "rt-multi-thread"] }
```

Then run the real Rust agent through the review wrapper:

```bash
cargo build
bash ../Agent-Capsule/scripts/start-local-review.sh -- cargo run --bin agent
```

Run that command from the Rust crate directory. The launcher preserves the caller working directory for `cargo run --bin agent` while it uses the Agent Capsule checkout for the local console and bridge.

The trace store uses the same layout as the Python SDK:

- `metadata/<trace_id>.json` for safe trace metadata.
- `payload-index/<trace_id>.json` for payload hashes and sidecar paths.
- `payloads/<trace_id>/*.enc` for Fernet-encrypted local payload sidecars.
- `keys/local.key` for the local Fernet key when `AGENT_CAPSULE_TRACE_KEY` is not supplied.

That makes a Rust agent usable with the local console/evidence path:

```bash
cd "$APP_ROOT"
bash "$AGENT_CAPSULE_CHECKOUT/scripts/start-local-review.sh" -- cargo run --bin agent
bash "$AGENT_CAPSULE_CHECKOUT/scripts/start-local-review.sh" -- ./target/release/agent
```

Boundary: Rust is a supported source SDK for local evaluation. It supports the local trace store, safe evidence export, and explicit local reveal through the Python bridge. Python remains the most complete SDK for replay and package-release workflows.

## Run Tests

```bash
cargo test
```

The Rust SDK uses serde JSON classification, records tracing spans around wrapped calls, writes safe trace metadata without raw payload values, and includes Tokio tests for async wrapper behavior.
