# MCP/Gateway Policy Profile

Agent Capsule can export a software-local MCP/gateway policy profile from `agent-capsule.policy.yaml`. The profile gives founders, security reviewers, and enterprise buyers a compact view of which tool-like destinations are declared, which data classes may leave, which fields must be redacted, and which data classes require human approval.

This is a share-safe policy posture artifact. It does not include raw prompts, documents, model outputs, tool payload bodies, private review links, JWTs, private keys, local service logs, or encrypted payload sidecars.

## Create

```bash
python3 scripts/create-mcp-gateway-policy-profile.py \
  --policy agent-capsule.policy.yaml \
  --output .agent-capsule/mcp-gateway-policy-profile.json
```

The command writes:

- `.agent-capsule/mcp-gateway-policy-profile.json`
- `.agent-capsule/mcp-gateway-policy-profile.json.sha256`

## Verify

```bash
python3 scripts/create-mcp-gateway-policy-profile.py \
  --verify .agent-capsule/mcp-gateway-policy-profile.json \
  --policy agent-capsule.policy.yaml \
  --verification-output .agent-capsule/mcp-gateway-policy-profile.verify.json
```

The verifier writes `agent_capsule.mcp_gateway_policy_profile_verification` and fails if the profile hash no longer matches the source policy, if reviewer-safety flags are not false, if secrets are not blocked by default, or if the profile claims external cMCP certification, hardware-backed gateway attestation, or third-party AgentTrust acceptance.

## Claims

This profile proves software-local policy posture only:

- Destination declarations and risks from the Agent Capsule policy.
- Tool-like destination controls for allowed data, redaction, and approval.
- Secret blocking posture.
- Share-safe reviewer flags.

It does not claim external cMCP certification, hardware-backed TEE gateway attestation, or third-party AgentTrust acceptance. Those claims require independent verifier evidence attached through `agent_capsule.external_assurance_evidence.v1` and bound into the enterprise trust record.
