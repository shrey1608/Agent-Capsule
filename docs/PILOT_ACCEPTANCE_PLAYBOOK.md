# Pilot Acceptance Playbook

This playbook operationalizes the GTM decision from `plan.md`: sell first to deal-stuck regulated startups, then use every packet review to seed recognition with enterprise security reviewers.

## Target Customer

Sell only when the startup has:

- A named enterprise deal blocked by AI-agent security, compliance, PHI, payment, or data-egress review.
- One real agent workflow that can run in staging or the customer's VPC.
- A buyer or champion who can introduce the receiving security reviewer.
- Willingness to run a 90-day paid pilot with a written acceptance criterion.

Disqualify broad self-serve curiosity, generic AI observability needs, or teams without a blocked deal.

## 90-Day Pilot Contract

- Pilot fee: fixed 90-day fee, creditable to annual contract.
- Deployment: in-VPC sidecar unless the customer explicitly approves hosted non-regulated use.
- Success criterion: by day 90, the customer's enterprise reviewer accepts a TracerYX packet as useful control evidence for the named deal.
- Required evidence: one signed packet from the customer workflow, offline verifier result, p99 boundary latency report, security-review packet, BAA path if PHI is in scope.
- Exit decision: convert to annual, extend once for a named reviewer blocker, or end the pilot.

## Reviewer Acceptance Path

1. Send `docs/SECURITY_REVIEW_PACKET.md`, `docs/TRACERYX_PACKET_SPEC.md`, `docs/TRACERYX_THREAT_MODEL.md`, and the offline verifier.
2. Run the customer workflow through the sidecar.
3. Export the signed packet and public key.
4. Ask the reviewer to verify packet hash, Ed25519 signature, chain link, TRACE projection, and plaintext exclusion.
5. Record every reviewer objection as a missing-proof item, not as generic feedback.
6. Close objections with updated docs, packet fields, policy controls, or explicit human-only gaps.

## Audit-Firm Conversation

Ask one assurance or security-review partner to answer:

- Would this packet be acceptable supporting evidence for SOC 2 control operation review?
- Which packet fields are insufficient or ambiguous?
- Which verifier result needs to be independent, public, or auditor-run?
- Which compliance mappings need owner/cadence evidence?
- What language must be removed to avoid overclaiming?

Do not claim audit-firm acceptance until a named reviewer or firm has accepted a packet in writing.

## Founder Sales Script

Lead with the blocked deal:

`TracerYX runs inside your VPC next to your agent. It enforces data-egress policy and gives your buyer a signed packet they can verify offline, without sending raw prompts or tool payloads to our hosted SaaS.`

Do not lead with dashboard UX, generic observability, or broad compliance automation.

## Definition Of Done

- Customer workflow runs through TracerYX sidecar or OTLP ingest.
- Packet verifies offline.
- Packet excludes raw prompts, model outputs, tool payload bodies, API keys, and private links.
- p99 boundary latency report is attached.
- BAA path is available when PHI is in scope.
- A named enterprise reviewer gives an accept, reject, or specific missing-proof list.
