# TracerYX Threat Model

TracerYX packets are tamper-evident, not tamper-proof.

## What The Packet Proves

- The packet body was canonicalized and Ed25519-signed by the TracerYX signing key identified by `keyId`.
- The canonical hash matches the signed body.
- The packet links to the previous packet hash for the same org when a previous packet exists.
- The signed body contains the runtime lineage, egress ledger, policy decisions, compliance pointers, OTLP export, and TRACE-compatible projection that were persisted by the TracerYX runtime.

## What The Packet Does Not Prove

- It does not prove the host was uncompromised.
- It does not prove a privileged operator could not suppress, alter, or fabricate inputs before the TracerYX process saw them.
- It does not prove confidential-compute or TEE attestation.
- It does not claim external TRACE, AgentTrust, SOC 2, PCI, or audit-firm certification.
- It does not replace a BAA, DPA, subprocessor review, retention agreement, or customer-specific legal review.

## Trust Assumptions

- Reviewers trust the public key through an agreed channel such as `/runtime/trust`, an out-of-band key exchange, or a customer-managed signing key.
- Inline enforcement only applies when the customer's agent routes tool execution through the TracerYX boundary.
- OTLP ingest can prove observed lineage and packet integrity, but it cannot retroactively block egress that happened outside the TracerYX boundary.
- File-backed local storage is for evaluation and sidecar-local pilots. Hosted multi-tenant regulated data requires a managed database boundary and tenant-isolation test suite.

## Roadmap Gap

Hardware-backed TEE attestation and attestation-gated key release are the intended path from software-grade tamper evidence toward stronger host-integrity guarantees. Until that exists in the target environment, TracerYX must be described as software attestation only.
