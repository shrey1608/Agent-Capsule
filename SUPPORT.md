# Support

Agent Capsule is local-first evidence tooling for real-agent evaluations. Use the channels below based on the type of help needed.

## Product And Evaluation Help

For founder, customer, or enterprise evaluation help, open a public issue only if it can be described with safe metadata:

- Operating system and versions.
- Command shape after `--`.
- Console/local service error text with tokens removed.
- Safe run IDs, trace IDs, artifact paths, hashes, and policy findings.

Do not include raw prompts, documents, tool payload bodies, model outputs, secrets, API keys, user identifiers, private review links, bearer JWTs, encrypted sidecars, or local service logs containing secrets.

For private pilots, use the mutually approved private channel for any support exchange that cannot be handled with safe metadata. Share only completed feedback forms, safe artifact paths, SHA-256 hashes, sanitized error text, run IDs, trace IDs, and the generated `capsule ci check ...` command by default. Do not share private review links, JWTs, encrypted payload sidecars, raw trace payloads, local service logs, or customer data through public issues or reviewer packets.

## Local Review Troubleshooting Checklist

Include these safe details when filing an evaluation blocker:

- OS, Python, and Node versions.
- Exact command shape after `--`, with secrets removed.
- Whether the terminal printed `Agent Capsule is ready`.
- The `Validated new Agent Capsule trace: ...` line, if present.
- Console log path, local service log path, and local service metadata path printed by the script.
- Safe run ID, trace ID, artifact paths, SHA-256 hashes, and policy findings.

Do not include the private review link, `jwt`, bearer token, raw payloads, encrypted sidecars, or local service logs containing secrets.

## Security Reports

Use `SECURITY.md` for suspected vulnerabilities. Do not open public issues for authentication, payload reveal, trace-store access, safe-trace leakage, policy bypasses, or CI output that may expose sensitive data.

## Expected Response

Public issues are handled on a best-effort basis by maintainers. Security reports follow the response expectations in `SECURITY.md`.

## Useful Commands

```bash
bash scripts/preflight-local-review.sh
bash scripts/client-readiness-check.sh -- <real-agent-command>
python3 scripts/founder-feedback-summary.py --input-dir .agent-capsule/founder-feedback --strict
```
