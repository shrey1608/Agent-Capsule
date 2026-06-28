# Java SDK

Purpose: JVM instrumentation for enterprise agent services.

Status: supported source SDK for local evaluation. APIs are available for founder/customer testing and conformance checks from this checkout.

Tooling:

- Java 17+
- Plain `javac` and `java` for the conformance test

Implemented features:

- Builder-style configuration
- Annotation-based field classification
- HTTP and model client interceptors
- Guard Mode redaction before intercepted calls for Map/List/record payloads
- Local encrypted trace-store metadata and payload sidecars
- Shared schema and Python bridge conformance tests

## First Wrapper

This example is shaped for `start-local-review.sh`: it creates an intercepted tool span, sets a `Destination`, and sends structured fields so the local review validator sees non-empty observed data classes. Use Java annotations for stricter field classification in production code.

For production integration placement, one-shot service runners, framework adapter guidance, and policy patch workflow, see [../docs/real-agent-integration.md](../docs/real-agent-integration.md).

```java
package com.company;

import dev.agentcapsule.Capsule;
import dev.agentcapsule.Destination;
import dev.agentcapsule.Policy;
import java.util.Map;

public final class Agent {
    private Agent() {}

    public static void main(String[] args) throws Exception {
        Policy policy = new Policy(
            1,
            Map.of(),
            new Policy.Defaults("warn", "warn", "block")
        );
        Destination billingDestination = new Destination(
            "billing_system",
            "external_tool",
            "billing.example.com",
            "Billing",
            "high"
        );

        Capsule capsule = Capsule.builder()
            .mode("observe")
            .policy(policy)
            .agentName("invoice-agent")
            .build();

        Capsule.ThrowingFunction<Map<String, Object>, Map<String, Object>> tool =
            capsule.interceptHttp("billing.update_invoice", billingDestination, payload -> Map.of("ok", true));

        capsule.run("invoice-review", () -> tool.apply(Map.of(
            "account_id", "acct_123",
            "email", "reviewer@example.invalid"
        )));

        Capsule.Trace trace = capsule.trace();
        System.out.println(trace.runId());
    }
}
```

`Capsule` reads `AGENT_CAPSULE_TRACE_DIR`, so commands launched by `capsule run` or `scripts/start-local-review.sh` write the local trace store automatically. You can set `traceDir` explicitly for manual runs:

```java
Capsule capsule = Capsule.builder()
    .mode("observe")
    .policy(policy)
    .agentName("invoice-agent")
    .traceDir(".agent-capsule/traces")
    .build();
```

## Use From This Checkout

Until a Maven coordinate is published, compile the SDK source with the evaluator app and put both class roots on the classpath:

```bash
mkdir -p build/classes
find ../Agent-Capsule/sdk-java/src/main/java src/main/java -name '*.java' | sort > build/sources.txt
javac -d build/classes @build/sources.txt
bash ../Agent-Capsule/scripts/start-local-review.sh -- java -cp build/classes com.company.Agent
```

Run that command from the JVM app directory. The launcher preserves the caller working directory for classpaths and build files while it uses the Agent Capsule checkout for the local console and bridge.

The trace store uses the same layout as the Python SDK:

- `metadata/<trace_id>.json` for safe trace metadata.
- `payload-index/<trace_id>.json` for payload hashes and sidecar paths.
- `payloads/<trace_id>/*.enc` for Fernet-encrypted local payload sidecars.
- `keys/local.key` for the local Fernet key when `AGENT_CAPSULE_TRACE_KEY` is not supplied.

That makes a JVM agent usable with the local console/evidence path:

```bash
cd "$APP_ROOT"
bash "$AGENT_CAPSULE_CHECKOUT/scripts/start-local-review.sh" -- java -cp build/classes com.company.Agent
bash "$AGENT_CAPSULE_CHECKOUT/scripts/start-local-review.sh" -- ./gradlew run
```

Boundary: Java supports the local trace store, safe evidence export, and explicit local reveal through the Python bridge. Python remains the most complete SDK for replay and package-release workflows.

## Run Tests

```bash
mkdir -p build/classes
find src/main/java src/test/java -name '*.java' | sort > build/sources.txt
javac -d build/classes @build/sources.txt
java -cp build/classes dev.agentcapsule.ConformanceTest
```

The Java SDK uses explicit propagation helpers for asynchronous boundaries so developers can carry the active run context into executor or `CompletableFuture` work. It writes safe trace metadata without raw payload values.
