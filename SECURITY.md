# Security Policy

Agent Capsule handles metadata about AI agent runs and can manage encrypted local payload sidecars. Please report suspected vulnerabilities privately.

## Report Privately

Do not open public issues for suspected issues involving:

- Local review service authentication or session tokens.
- Payload encryption, payload reveal, or trace-store access.
- Safe trace export leaking plaintext.
- Policy bypasses or incorrect Guard Mode enforcement.
- CI output that may expose sensitive payloads.

Use GitHub private vulnerability reporting for this repository. If that is unavailable, email `security@agentcapsule.dev` with a short summary, affected component, reproduction steps, and any safe metadata needed to validate the issue. Do not include raw prompts, documents, tool payload bodies, model outputs, secrets, API keys, or user identifiers.

## Supported Versions

Security fixes target the main branch and any maintained release branches once they are published.

## Security Boundary

Agent Capsule is local-first evidence tooling. The default product path is:

- `capsule run` records raw payload sidecars encrypted in the local trace store.
- Safe trace metadata contains structure, timings, sizes, hashes, redaction markers, policy decisions, data classes, and destinations.
- `capsule view` starts a localhost-only local review service on `127.0.0.1`.
- The console calls the local review service with `Authorization: Bearer <jwt>` from the private review link. Browser review accepts only JWT-shaped `jwt=` values; legacy `token=` and `session=` query auth are scrubbed and ignored.
- The local review service verifies the JWT server-side, requires its session-binding claim to match the current local review session, and exposes safe session metadata through `GET /session`.
- The local review service requires bearer JWT authentication by default and safe metadata endpoints are exposed by default.
- Raw session-token authentication is disabled unless the local review service is started with explicit local compatibility mode. Raw session-token mode is diagnostic-only and cannot create customer proof artifacts.
- The local review service only emits CORS headers for the configured console origin. CORS is not an authentication boundary; treat private review links, bearer JWTs, and any raw session tokens as secrets.
- Local plaintext reveal is disabled unless the local review service is started with `--enable-payload-reveal`; reveal attempts are appended to the local audit log.

Agent Capsule does not replace production authorization, tenant isolation, cloud key management, model security review, or an application firewall. Treat the local review service as developer-machine tooling and do not expose it on a public interface.

## Data Flow And Storage

| Surface | Stored where | Leaves the machine by default | Notes |
| --- | --- | --- | --- |
| Raw prompts, documents, tool payload bodies, and model outputs | Encrypted local payload sidecars under `.agent-capsule/` | No | Do not commit or send these files. Delete local review data with `rm -rf .agent-capsule/review-sessions/<session-id>`. |
| Safe trace metadata | Local trace store and exported safe-trace JSON | Only when you export or send it | Contains IDs, timings, hashes, sizes, data classes, destinations, policy decisions, and redaction markers. |
| Browser-visible console data | Local review service responses | No hosted upload in the default path | The console reads safe metadata from `127.0.0.1` with a bearer JWT. |
| Evidence packages and buyer packets | Generated under `.agent-capsule/` | Only when you send the generated packet | Send only share-safe artifacts, hash sidecars, trust records, receipts, and readiness reports. |
| Tokens and signing secrets | Terminal/session environment and local run files | No | Treat private review links, JWTs, bearer tokens, raw session tokens, and trust-record signing secrets as secrets. |

## Token Guidance

Founder and evaluator access normally comes from `scripts/start-local-review.sh`, which runs the real agent, starts the local review service, and issues a private review link carrying a short-lived HS256 review access JWT as `jwt=...`. `capsule view` is the lower-level diagnostic service command. Tokens include issuer, audience, subject, company, issue time, expiry, JWT ID, role, and a `sid` session-binding hash for the current local review session. The default TTL is 120 minutes, and local review JWTs are capped at 8 hours even if a longer TTL is requested. Set `AGENT_CAPSULE_EVALUATION_TTL_MINUTES` when a shorter evaluation window is required. Rerun `start-local-review.sh` to refresh access, and avoid posting private review links or JWTs into shared tickets or public logs.

## Encryption And Payload Handling

Raw payload sidecars are local by default and should not be committed. Safe metadata, evidence packages, and customer reports must not include raw prompts, documents, model outputs, tool payload bodies, secrets, API keys, or user identifiers. Tests should prefer synthetic-sensitive values and scanner coverage rather than real customer data.

### Local Encryption Boundary

Payload sidecar encryption is a local development safeguard, not a workstation compromise boundary. By default, the trace key is local to the evaluator environment; operators can provide `AGENT_CAPSULE_TRACE_KEY` to control the key material used for a review run. Encryption is intended to reduce accidental plaintext exposure through browser views, exported safe metadata, public docs, CI logs, and customer packets. It does not protect against a malicious local user, a compromised operating system, shell history exposure, local filesystem access, debug tooling attached to the agent process, or a local review service intentionally exposed beyond loopback.

## Response Expectations

Security reports should receive an acknowledgement within 5 business days. Critical local review service authentication, payload-reveal, or plaintext-leak issues should be triaged before feature work.

## Privacy Baseline

Raw prompts, documents, model outputs, tool payload bodies, secrets, and user identifiers should not appear in committed fixtures, logs, CI output, or public documentation.
