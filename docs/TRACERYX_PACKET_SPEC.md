# TracerYX Evidence Packet Spec

Version: `traceryx.evidence.v2`

TracerYX evidence packets are the verifier-facing artifact. The hosted dashboard is only a viewer for producing, downloading, and reviewing this packet.

## Envelope

The packet envelope contains:

- `id`, `runId`, `orgId`, and `createdAt`.
- `canonicalHash`: SHA-256 of the canonical JSON packet body.
- `prevPacketHash`: hash-chain pointer to the previous packet for the org, or `null` for the first packet.
- `signature`: Ed25519 signature over the canonical JSON packet body.
- `signatureAlgorithm`: `Ed25519`.
- `keyId`: signing key identifier published by `/runtime/trust` and `/api/traceryx/trust/public-key`.
- `packet`: the signed body.

Canonical JSON sorts object keys lexicographically, omits `undefined`, and preserves array order. The same canonicalizer is used by the runtime, CLI verifier, and offline browser verifier.

## Signed Body

The signed body contains:

- `run`: run identity, trace id, model, source, execution mode, policy version, and timestamps.
- `chain.prevPacketHash`: the same previous-packet pointer as the envelope.
- `timeline`: span id, kind, status, and timestamp summary.
- `lineage`: safe graph nodes and edges.
- `egressLedger`: per-destination disposition summary.
- `policyControls`: individual allow/redact/hash/block decisions.
- `complianceControls`: SOC 2, GDPR Article 32, PCI-DSS, and EU AI Act control pointers.
- `otel`: OTLP-compatible export.
- `traceClaim`: TRACE-compatible trust-record projection.
- `limitations`: explicit software-attestation limitations.

Raw prompts, raw tool payloads, password hashes, API-key hashes, reviewer-share token hashes, and private signing keys are not included.

## TRACE-Compatible Projection

`packet.traceClaim` projects the richer TracerYX packet into a TRACE-style trust record:

- `eat_profile`
- `subject`
- `model`
- `runtime`
- `policy`
- `data_class`
- `tool_transcript`
- `build_provenance`
- `appraisal`
- `transparency`
- `cnf`

TracerYX treats this as a compatibility layer, not a claim of external TRACE certification. The full packet remains the source of truth and the TRACE projection is covered by the same Ed25519 signature because it is inside the signed body.

## Verification

Verification succeeds only when:

- The canonical body hash equals `canonicalHash`.
- The Ed25519 signature verifies against the published public key.
- `packet.chain.prevPacketHash` matches the envelope `prevPacketHash`.
- The previous packet, when supplied, has a `canonicalHash` equal to the expected previous hash.

Use either:

```bash
npm run verify:packet -- packet.json --public-key public-key.pem --previous previous-packet.json --json
```

or the static offline page at `agent-capsule-console/public/traceryx-offline-verifier.html`.
