import { requireRuntimeSession } from "@/lib/traceryx/auth";
import { verifyEvidencePacket } from "@/lib/traceryx/evidence";
import { getEvidencePacketForOrg, getRuntimeSigningKey, listEvidencePackets } from "@/lib/traceryx/store";
import type { ControlResult, PolicyDecision } from "@/lib/traceryx/types";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

function esc(value: unknown) {
  return String(value ?? "").replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
}

function countByAction(decisions: PolicyDecision[]) {
  const counts = new Map<string, number>();
  for (const decision of decisions) {
    const key = decision.shadowed ? `${decision.action} (shadow)` : decision.action;
    counts.set(key, (counts.get(key) ?? 0) + 1);
  }
  return Array.from(counts.entries());
}

function groupControls(controls: ControlResult[]) {
  const groups = new Map<string, ControlResult[]>();
  for (const control of controls) {
    const list = groups.get(control.framework) ?? [];
    list.push(control);
    groups.set(control.framework, list);
  }
  return Array.from(groups.entries());
}

export async function GET(_request: Request, { params }: { params: Promise<{ id: string }> }) {
  let session;
  try {
    session = await requireRuntimeSession();
  } catch {
    return new Response("Authentication required.", { status: 401 });
  }
  const { id } = await params;
  const packet = await getEvidencePacketForOrg(session.orgId, id);
  if (!packet) return new Response("Evidence packet not found.", { status: 404 });

  const [signingKey, orgPackets] = await Promise.all([getRuntimeSigningKey(), listEvidencePackets(session.orgId)]);
  const previous = packet.prevPacketHash ? orgPackets.find((candidate) => candidate.canonicalHash === packet.prevPacketHash) ?? null : null;
  const verification = verifyEvidencePacket(packet, signingKey.publicKeyPem, { previous });

  const body = packet.packet;
  const decisions = body.policyControls;
  const actionCounts = countByAction(decisions);
  const controlGroups = groupControls(body.complianceControls);
  const passCount = body.complianceControls.filter((control) => control.status === "pass").length;

  const html = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>TracerYX Attestation Report — ${esc(packet.id)}</title>
<style>
  body { font-family: -apple-system, "Segoe UI", Roboto, Helvetica, Arial, sans-serif; color: #1f2430; margin: 40px auto; max-width: 860px; padding: 0 16px; line-height: 1.45; }
  h1 { font-size: 22px; margin-bottom: 2px; } h2 { font-size: 16px; margin-top: 28px; border-bottom: 1px solid #d9dce3; padding-bottom: 4px; }
  .muted { color: #667085; font-size: 13px; }
  .banner { border-radius: 8px; padding: 12px 16px; font-weight: 600; margin: 16px 0; }
  .ok { background: #ecfdf5; color: #047857; border: 1px solid #a7f3d0; }
  .bad { background: #fef2f2; color: #b91c1c; border: 1px solid #fecaca; }
  table { border-collapse: collapse; width: 100%; font-size: 13px; margin-top: 8px; }
  th, td { border: 1px solid #d9dce3; padding: 6px 8px; text-align: left; vertical-align: top; }
  th { background: #f4f5f8; }
  code { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12px; word-break: break-all; }
  .pass { color: #047857; font-weight: 600; } .fail { color: #b91c1c; font-weight: 600; }
  footer { margin-top: 32px; font-size: 12px; color: #667085; border-top: 1px solid #d9dce3; padding-top: 12px; }
  @media print { body { margin: 12px auto; } }
</style>
</head>
<body>
<h1>TracerYX Attestation Report</h1>
<p class="muted">Packet <code>${esc(packet.id)}</code> · Run <code>${esc(packet.runId)}</code> · Generated ${esc(new Date().toISOString())}</p>

<div class="banner ${verification.verified ? "ok" : "bad"}">
  ${verification.verified ? "VERIFIED — signature, canonical hash, and chain link check out." : "VERIFICATION FAILED — do not rely on this packet."}
</div>

<h2>Verification detail</h2>
<table>
  <tr><th>Check</th><th>Result</th></tr>
  <tr><td>Ed25519 signature (key <code>${esc(verification.keyId)}</code>)</td><td class="${verification.signatureValid ? "pass" : "fail"}">${verification.signatureValid ? "valid" : "invalid"}</td></tr>
  <tr><td>Canonical SHA-256 hash</td><td class="${verification.canonicalValid ? "pass" : "fail"}">${verification.canonicalValid ? "matches" : "mismatch"}</td></tr>
  <tr><td>Hash-chain envelope</td><td class="${verification.chainEnvelopeValid ? "pass" : "fail"}">${verification.chainEnvelopeValid ? "consistent" : "inconsistent"}</td></tr>
  <tr><td>Chain link to previous packet</td><td class="${verification.chainLinkValid ? "pass" : "fail"}">${verification.chainLinkValid ? (verification.prevPacketHash ? "linked" : "genesis packet") : "missing previous packet"}</td></tr>
  <tr><td>TRACE-compatible trust record</td><td class="${verification.traceCompatible ? "pass" : "fail"}">${verification.traceCompatible ? "present" : "absent"}</td></tr>
  <tr><td>Canonical hash</td><td><code>${esc(packet.canonicalHash)}</code></td></tr>
  <tr><td>Previous packet hash</td><td><code>${esc(verification.prevPacketHash ?? "null (genesis)")}</code></td></tr>
</table>

<h2>Run summary</h2>
<table>
  <tr><td>Agent</td><td>${esc(body.run.agentName)}</td></tr>
  <tr><td>Status</td><td>${esc(body.run.status)}</td></tr>
  <tr><td>Model / source</td><td>${esc(body.run.model)} · ${esc(body.run.source)} · ${esc(body.run.executionMode)}</td></tr>
  <tr><td>Policy version</td><td>${esc(body.run.policyVersion)}</td></tr>
  <tr><td>Window</td><td>${esc(body.run.createdAt)} → ${esc(body.run.completedAt)}</td></tr>
</table>

<h2>Boundary decisions (${decisions.length})</h2>
<table>
  <tr><th>Disposition</th><th>Count</th></tr>
  ${actionCounts.map(([action, count]) => `<tr><td>${esc(action)}</td><td>${count}</td></tr>`).join("")}
</table>
<table>
  <tr><th>Tool</th><th>Destination</th><th>Action</th><th>Data classes</th><th>Matched rules</th></tr>
  ${decisions.map((decision) => `<tr><td>${esc(decision.toolName)}</td><td>${esc(decision.destination)}</td><td>${esc(decision.action)}${decision.shadowed ? " (shadow)" : ""}</td><td>${esc(decision.dataClasses.join(", "))}</td><td><code>${esc((decision.matchedRules ?? []).join(", ") || "n/a")}</code></td></tr>`).join("")}
</table>

<h2>Compliance control matrix (${passCount}/${body.complianceControls.length} pass)</h2>
${controlGroups.map(([framework, controls]) => `
<h3 style="font-size:14px;margin-bottom:0;">${esc(framework)}</h3>
<table>
  <tr><th>Control</th><th>Status</th><th>Evidence</th></tr>
  ${controls.map((control) => `<tr><td>${esc(control.control)}</td><td class="${control.status === "pass" ? "pass" : "fail"}">${esc(control.status)}</td><td>${esc(control.evidence)}</td></tr>`).join("")}
</table>`).join("")}

<h2>Limitations (verbatim from the signed packet)</h2>
<ul>${body.limitations.map((limitation) => `<li>${esc(limitation)}</li>`).join("")}</ul>

<footer>
  This report was rendered from the signed evidence packet. To verify independently without trusting this server, download the packet JSON and the public key, then run
  <code>npm run verify:packet -- packet.json --public-key public-key.pem</code> or use the offline HTML verifier. TracerYX packets are tamper-evident, not tamper-proof; see the threat model.
</footer>
</body>
</html>`;

  return new Response(html, {
    headers: {
      "content-type": "text/html; charset=utf-8",
      "content-disposition": `inline; filename="traceryx-attestation-${packet.id}.html"`
    }
  });
}
