import { expect, test } from "@playwright/test";

test("runtime entry opens the product flow without a landing page", async ({ page }) => {
  await page.goto("/runtime");
  await expect(page).toHaveURL(/\/runtime\/signup/);
  await expect(page.getByRole("heading", { name: "Create your TracerYX workspace" })).toBeVisible();
  await expect(page.getByText("Keep your observability stack. Add the security plane.")).toHaveCount(0);
});

test("runtime user can run an agent and verify signed evidence", async ({ page }, testInfo) => {
  test.setTimeout(60_000);
  const email = `runtime-${testInfo.project.name}-${Date.now()}@example.com`;
  const company = `Acme Agent Platform ${testInfo.project.name}-${Date.now()}`;
  const resolution = `Added external review links and signed packet export for ${testInfo.project.name}.`;

  await page.goto("/runtime/signup");
  await page.getByLabel("Name").fill("Runtime Reviewer");
  await page.getByLabel("Email").fill(email);
  await page.getByLabel("Password").fill("runtime-password");
  await page.getByRole("button", { name: /Create workspace/ }).click();

  await expect(page).toHaveURL(/\/runtime\/dashboard/, { timeout: 15_000 });
  await expect(page.getByRole("heading", { name: /Watch, contain, and prove/ })).toBeVisible();
  await expect(page.getByRole("heading", { name: "Reviewer targets" })).toBeVisible();
  await expect(page.getByText("0/5 external roles covered")).toBeVisible();
  await expect(page.locator('[data-dashboard-reviewer-target="startup-founder"]').getByText("missing", { exact: true })).toBeVisible();
  await page.getByRole("button", { name: /Run protected agent/ }).click();

  await expect(page.getByText("Download packet")).toBeVisible({ timeout: 20_000 });
  await expect(page.getByText("OTel export")).toBeVisible();
  const graph = page.getByRole("img", { name: "Run data-lineage graph" });
  await expect(graph).toBeVisible();
  await expect(graph.getByText("payments.traceryx.local", { exact: true })).toBeVisible();
  await expect(page.getByRole("heading", { name: "Founder and enterprise readiness" })).toBeVisible();
  await expect(page.getByRole("button", { name: "Create external review link" })).toBeDisabled();
  const earlyShareResponse = await page.request.post("/api/traceryx/reviewer-share");
  expect(earlyShareResponse.status()).toBe(409);
  const earlySharePayload = await earlyShareResponse.json();
  expect(earlySharePayload.checklist.some((item: { id: string; status: string }) => item.id === "containment-run" && item.status === "missing")).toBeTruthy();

  await page.getByLabel("Scenario").selectOption("prompt-injection");
  const containmentRunResponsePromise = page.waitForResponse((response) => response.url().includes("/api/traceryx/runs") && response.request().method() === "POST");
  await page.getByRole("button", { name: /Run protected agent/ }).click();
  const containmentRunResponse = await containmentRunResponsePromise;
  expect(containmentRunResponse.ok()).toBeTruthy();
  const containmentRunPayload = await containmentRunResponse.json();
  expect(containmentRunPayload.run.status).toBe("blocked");
  await expect(page.getByText("At least one run proves a blocked boundary action.")).toBeVisible();
  await expect(page.getByRole("button", { name: "Create external review link" })).toBeEnabled();

  const cisoProofPrompt = "Policy decisions that show allowed, redacted, hashed, and blocked boundary outcomes.";
  await expect(page.locator("[data-dashboard-review-prompt-actions]")).toBeVisible();
  await page.getByRole("button", { name: `Use proof prompt: ${cisoProofPrompt}` }).click();
  await expect(page.getByLabel("Verdict", { exact: true })).toHaveValue("needs-changes");
  await expect(page.getByLabel("Requested proof")).toHaveValue(cisoProofPrompt);
  await expect(page.getByRole("textbox", { name: "Objection" })).toHaveValue(`Missing proof: ${cisoProofPrompt}`);
  await expect(page.getByLabel("Readiness score", { exact: true })).toHaveValue("2");
  await page.getByLabel("Verdict", { exact: true }).selectOption("approve");
  await expect(page.getByLabel("Evidence area")).toBeVisible();
  await expect(page.getByLabel("Objection priority")).toHaveCount(0);
  await expect(page.getByLabel("Approval note")).toBeVisible();
  await expect(page.getByLabel("Approval note")).toHaveValue("");
  await expect(page.getByLabel("Evidence inspected")).toBeVisible();
  await expect(page.getByLabel("Evidence inspected")).toHaveValue("");
  await expect(page.locator("[data-dashboard-review-prompt-actions]")).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Save reviewer approval" })).toBeVisible();
  await page.getByLabel("Verdict", { exact: true }).selectOption("blocked");
  await expect(page.getByLabel("Missing proof area")).toBeVisible();
  await expect(page.getByLabel("Objection priority")).toBeVisible();
  await expect(page.getByRole("textbox", { name: "Objection" })).toBeVisible();
  await expect(page.getByLabel("Requested proof")).toBeVisible();
  await expect(page.getByRole("button", { name: "Save reviewer objection" })).toBeVisible();
  await page.getByLabel("Company").fill(company);
  await page.getByLabel("Missing proof area").selectOption("compliance-mapping");
  await page.getByRole("textbox", { name: "Objection" }).fill("Need proof that blocked tool calls are persisted for security review.");
  await page.getByLabel("Requested proof").fill("Show a signed evidence packet and public verification URL.");
  await page.getByLabel("Verdict", { exact: true }).selectOption("blocked");
  await page.getByLabel("Readiness score", { exact: true }).fill("2");
  const saveFeedbackResponsePromise = page.waitForResponse((response) => response.url().includes("/api/traceryx/reviewer-feedback") && response.request().method() === "POST");
  await page.getByRole("button", { name: "Save reviewer objection" }).click();
  const saveFeedbackResponse = await saveFeedbackResponsePromise;
  expect(saveFeedbackResponse.ok()).toBeTruthy();
  const saveFeedbackPayload = await saveFeedbackResponse.json();
  expect(saveFeedbackPayload.feedback.company).toBe(company);
  expect(saveFeedbackPayload.feedback.gapCategory).toBe("compliance-mapping");
  expect(saveFeedbackPayload.feedback.verdict).toBe("blocked");
  expect(saveFeedbackPayload.feedback.readinessScore).toBe(2);
  const savedFeedback = page.locator(`[data-feedback-id="${saveFeedbackPayload.feedback.id}"]`);
  await expect(savedFeedback.getByText(company)).toBeVisible();
  await expect(savedFeedback.getByText("Source: dashboard")).toBeVisible();
  await savedFeedback.getByPlaceholder("Resolution note").fill(resolution);
  await savedFeedback.getByRole("button", { name: "Mark resolved" }).click();
  await expect(savedFeedback.getByText(`Resolution: ${resolution}`)).toBeVisible();
  await expect(page.getByText("1/5 roles covered")).toBeVisible();
  await expect(page.locator('[data-dashboard-reviewer-target="ciso-buyer"]').getByText("needs external review", { exact: true })).toBeVisible();
  await expect(page.getByRole("heading", { name: "Resolved improvements" })).toBeVisible();
  await expect(page.locator('[data-dashboard-resolved-improvement="compliance-mapping"]').getByText("1 resolved / 0 open")).toBeVisible();
  await expect(page.getByRole("heading", { name: "Improvement ledger" })).toBeVisible();
  await expect(page.locator(`[data-dashboard-improvement="${saveFeedbackPayload.feedback.id}"]`).getByText(resolution)).toBeVisible();
  await expect(page.locator(`[data-dashboard-improvement="${saveFeedbackPayload.feedback.id}"]`).getByText("Objection: Need proof that blocked tool calls are persisted for security review.")).toBeVisible();
  const cisoTargetShareResponsePromise = page.waitForResponse((response) => response.url().includes("/api/traceryx/reviewer-share") && response.request().method() === "POST");
  await page.locator('[data-dashboard-reviewer-target="ciso-buyer"]').getByRole("button", { name: "Create link for CISO buyer" }).click();
  const cisoTargetShareResponse = await cisoTargetShareResponsePromise;
  expect(cisoTargetShareResponse.ok()).toBeTruthy();
  const cisoTargetSharePayload = await cisoTargetShareResponse.json();
  expect(cisoTargetSharePayload.share.targetRole).toBe("ciso-buyer");
  await expect(page.getByLabel("Review persona")).toHaveValue("ciso-buyer");
  await expect(page.locator(`[data-share-id="${cisoTargetSharePayload.share.id}"]`).getByText("Target: CISO buyer")).toBeVisible();
  await expect(page.locator('[data-dashboard-reviewer-target="ciso-buyer"]').getByText("awaiting external response", { exact: true })).toBeVisible();
  await expect(page.locator('[data-dashboard-reviewer-rubric="ciso-buyer"]').getByText("Can the packet prove TracerYX stops unsafe agent actions instead of only observing them?")).toBeVisible();
  await expect(page.locator('[data-dashboard-target-share-status="ciso-buyer"]').getByText("1 active external link pending")).toBeVisible();
  await expect(page.locator('[data-dashboard-reviewer-target="ciso-buyer"]').getByRole("button", { name: "Create another link for CISO buyer" })).toBeVisible();
  await page.getByLabel("Review persona").selectOption("startup-founder");
  await expect(page.getByLabel("Review persona")).toHaveValue("startup-founder");
  await expect(page.getByRole("link", { name: "Download reviewer packet" })).toBeVisible();
  const reviewerPacketResponse = await page.request.get("/api/traceryx/reviewer-packet");
  expect(reviewerPacketResponse.ok()).toBeTruthy();
  const reviewerPacket = await reviewerPacketResponse.json();
  expect(reviewerPacket.schema).toBe("traceryx.reviewer_packet.v1");
  expect(reviewerPacket.generatedFrom.runs).toBeGreaterThan(1);
  expect(reviewerPacket.generatedFrom.resolvedFeedback).toBeGreaterThan(0);
  expect(reviewerPacket.generatedFrom.openReviewSignals).toBe(0);
  expect(reviewerPacket.generatedFrom.openReviewerObjections).toBe(0);
  expect(reviewerPacket.reviewLoop.openObjections).toBe(0);
  expect(reviewerPacket.reviewLoop.criticalOpenObjections).toBe(0);
  expect(reviewerPacket.generatedFrom.reviewerSignal.blockedCount).toBeGreaterThan(0);
  expect(reviewerPacket.generatedFrom.reviewerSignal.averageReadinessScore).toBeGreaterThan(0);
  expect(reviewerPacket.generatedFrom.reviewerCoverage.requiredRoles).toBe(5);
  expect(reviewerPacket.generatedFrom.reviewerCoverage.coveredRoles).toBe(1);
  expect(reviewerPacket.generatedFrom.reviewerCoverage.externalCoveredRoles).toBe(0);
  expect(reviewerPacket.generatedFrom.pendingReviewerInvitations.activeLinks).toBe(1);
  expect(reviewerPacket.generatedFrom.pendingReviewerInvitations.respondedLinks).toBe(0);
  expect(reviewerPacket.generatedFrom.pendingReviewerInvitations.respondedRoles).toEqual([]);
  expect(reviewerPacket.generatedFrom.reviewLinkLedger).toMatchObject({
    totalLinks: 1,
    awaitingResponseLinks: 1,
    respondedLinks: 0,
    disabledLinks: 0
  });
  expect(reviewerPacket.generatedFrom.reviewLinkLedger.links.some((link: { shareId: string; targetRole?: string; status: string; responseRecorded: boolean }) => link.shareId === cisoTargetSharePayload.share.id && link.targetRole === "ciso-buyer" && link.status === "awaiting-response" && !link.responseRecorded)).toBeTruthy();
  expect(JSON.stringify(reviewerPacket.generatedFrom.reviewLinkLedger)).not.toContain("token");
  expect(reviewerPacket.generatedFrom.reviewerRubrics).toHaveLength(5);
  expect(reviewerPacket.generatedFrom.reviewerRubrics.some((rubric: { role: string; challengeQuestions: string[] }) => rubric.role === "ciso-buyer" && rubric.challengeQuestions.includes("Can the packet prove TracerYX stops unsafe agent actions instead of only observing them?"))).toBeTruthy();
  expect(reviewerPacket.reviewLoop.reviewerRubrics.some((rubric: { role: string; missingProofPrompts: string[] }) => rubric.role === "security-reviewer" && rubric.missingProofPrompts.includes("One-time external review response behavior for each review link."))).toBeTruthy();
  expect(reviewerPacket.generatedFrom.pendingReviewerInvitations.roles.some((role: { role: string; activeLinks: number; latestExpiresAt?: string }) => role.role === "ciso-buyer" && role.activeLinks === 1 && Boolean(role.latestExpiresAt))).toBeTruthy();
  expect(reviewerPacket.reviewLoop.pendingReviewerInvitations.activeLinks).toBe(reviewerPacket.generatedFrom.pendingReviewerInvitations.activeLinks);
  expect(reviewerPacket.reviewLoop.nextReviewerTargets.some((target: { role: string; status: string; pendingExternalLinks: number }) => target.role === "ciso-buyer" && target.status === "awaiting-external-response" && target.pendingExternalLinks === 1)).toBeTruthy();
  expect(reviewerPacket.generatedFrom.reviewerCoverage.missingExternalRoles).toContain("CISO buyer");
  expect(reviewerPacket.generatedFrom.reviewerCoverage.roles.some((role: { role: string; total: number; resolvedObjections: number; status: string }) => role.role === "ciso-buyer" && role.total > 0 && role.resolvedObjections > 0 && role.status === "covered")).toBeTruthy();
  expect(reviewerPacket.generatedFrom.scenarioCoverage.allowedRuns).toBeGreaterThan(0);
  expect(reviewerPacket.generatedFrom.scenarioCoverage.containmentRuns).toBeGreaterThan(0);
  expect(reviewerPacket.generatedFrom.missingProofThemes.some((theme: { category: string; total: number; resolved: number }) => theme.category === "compliance-mapping" && theme.total > 0 && theme.resolved > 0)).toBeTruthy();
  expect(reviewerPacket.generatedFrom.launchChecklist.every((item: { status: string }) => item.status === "ready")).toBeTruthy();
  expect(reviewerPacket.reviewLoop.improvementLedger.some((item: { company?: string; objection?: string; requestedProof: string; resolution: string; gapCategory?: string; status: string }) => item.company === company && item.gapCategory === "compliance-mapping" && item.objection === "Need proof that blocked tool calls are persisted for security review." && item.requestedProof === "Show a signed evidence packet and public verification URL." && item.resolution === resolution && item.status === "resolved")).toBeTruthy();
  expect(reviewerPacket.reviewLoop.humanValidationRequired).toContain("Confidential-compute attestation requires real CPU/GPU TEE hardware and attestation-gated key release before it can be claimed.");
  expect(reviewerPacket.runs[0].evidence.publicVerifyPath).toMatch(/\/runtime\/verify\//);
  expect(reviewerPacket.reviewerFeedback.some((item: { company: string; gapCategory?: string; objection?: string; blocker?: string; status: string; resolution?: string; verdict?: string; readinessScore?: number }) => item.company === company && item.gapCategory === "compliance-mapping" && item.objection === "Need proof that blocked tool calls are persisted for security review." && item.blocker === item.objection && item.status === "resolved" && item.resolution === resolution && item.verdict === "blocked" && item.readinessScore === 2)).toBeTruthy();
  expect(reviewerPacket.humanOnlyGaps).toContain("A published SOC 2 Type II report is not claimed by this runtime packet.");
  expect(reviewerPacket.reviewerChecklist).toContain("Record any startup, platform, CISO, security, or procurement approval or objection in the reviewer loop.");
  const verifyHref = await page.getByRole("link", { name: /Public verify/ }).getAttribute("href");
  const createShareResponsePromise = page.waitForResponse((response) => response.url().includes("/api/traceryx/reviewer-share") && response.request().method() === "POST");
  await page.getByRole("button", { name: "Create external review link" }).click();
  const createShareResponse = await createShareResponsePromise;
  expect(createShareResponse.ok()).toBeTruthy();
  const createSharePayload = await createShareResponse.json();
  const createdShareId = createSharePayload.share.id;
  expect(createSharePayload.share.targetRole).toBe("startup-founder");
  const externalReviewHref = createSharePayload.reviewPath;
  const createdShare = page.locator(`[data-share-id="${createdShareId}"]`);
  await expect(createdShare.getByText("Target: Startup founder")).toBeVisible();
  const externalReviewLink = createdShare.getByRole("link", { name: "Open external review link" });
  await expect(externalReviewLink).toBeVisible();
  expect(externalReviewHref).toMatch(/\/runtime\/review\//);
  const shareList = await (await page.request.get("/api/traceryx/reviewer-share")).json();
  expect(shareList.shares.find((share: { id: string }) => share.id === createdShareId).tokenHash).toBeUndefined();
  expect(shareList.shares.find((share: { id: string }) => share.id === createdShareId).targetRole).toBe("startup-founder");
  await page.goto(externalReviewHref!);
  await expect(page.getByRole("heading", { name: "External TracerYX review" })).toBeVisible();
  await expect(page.getByText("Target reviewer: startup founder")).toBeVisible();
  await expect(page.locator('[data-public-reviewer-rubric="startup-founder"]').getByText("Reviewer rubric")).toBeVisible();
  await expect(page.locator('[data-public-reviewer-rubric="startup-founder"]').getByText("Would this remove enough security-review friction to justify a pilot?")).toBeVisible();
  await expect(page.locator('[data-public-reviewer-rubric="startup-founder"]').getByText("Named design-partner interest or a clear human-only note that no real logos are claimed.")).toBeVisible();
  const deploymentProofPrompt = "Concrete VPC sidecar or inline boundary integration path for a first production agent.";
  await page.locator("[data-public-review-prompt-actions]").getByRole("button", { name: `Use proof prompt: ${deploymentProofPrompt}` }).click();
  await expect(page.getByLabel("Verdict", { exact: true })).toHaveValue("needs-changes");
  await expect(page.getByLabel("Requested proof")).toHaveValue(deploymentProofPrompt);
  await expect(page.getByRole("textbox", { name: "Objection" })).toHaveValue(`Missing proof: ${deploymentProofPrompt}`);
  await expect(page.getByLabel("Readiness score", { exact: true })).toHaveValue("2");
  await expect(page.getByText("Allowed run").first()).toBeVisible();
  await expect(page.getByText("Containment run").first()).toBeVisible();
  await expect(page.getByText("Compliance mapping").first()).toBeVisible();
  await expect(page.getByText("Review signals", { exact: true })).toBeVisible();
  await expect(page.getByText("Approvals", { exact: true })).toBeVisible();
  await expect(page.getByRole("heading", { name: "Reviewer coverage" })).toBeVisible();
  await expect(page.getByText("1/5 roles covered")).toBeVisible();
  await expect(page.getByText("0/5 external roles covered")).toBeVisible();
  await expect(page.locator('[data-reviewer-role="startup-founder"]').getByText("missing")).toBeVisible();
  await expect(page.locator('[data-reviewer-role="ciso-buyer"]').getByText("covered")).toBeVisible();
  await expect(page.getByRole("heading", { name: "Review loop snapshot" })).toBeVisible();
  await expect(page.getByRole("heading", { name: "Reviewer targets" })).toBeVisible();
  await expect(page.locator('[data-reviewer-target="startup-founder"]').getByText("awaiting external response", { exact: true })).toBeVisible();
  await expect(page.locator('[data-reviewer-target="ciso-buyer"]').getByText("awaiting external response", { exact: true })).toBeVisible();
  await expect(page.locator('[data-reviewer-target-invitation="startup-founder"]').getByText("1 active external link pending")).toBeVisible();
  await expect(page.locator('[data-reviewer-target-invitation="ciso-buyer"]').getByText("1 active external link pending")).toBeVisible();
  await expect(page.getByRole("heading", { name: "Resolved improvements" })).toBeVisible();
  await expect(page.getByText("1 resolved / 0 open")).toBeVisible();
  await expect(page.getByRole("heading", { name: "Improvement ledger" })).toBeVisible();
  await expect(page.getByText(resolution)).toBeVisible();
  await expect(page.getByText("Requested proof: Show a signed evidence packet and public verification URL.")).toBeVisible();
  await expect(page.getByText("Open objections", { exact: true }).first()).toBeVisible();
  await expect(page.getByRole("heading", { name: "Human validation still required" })).toBeVisible();
  await expect(page.getByRole("heading", { name: "Runtime proof reviewers can inspect" })).toBeVisible();
  await expect(page.getByRole("heading", { name: "Share approval or objections." })).toBeVisible();
  await expect(page.getByRole("img", { name: /External review lineage graph/ }).first()).toBeVisible();
  await expect(page.getByRole("heading", { name: "Egress ledger" }).first()).toBeVisible();
  await expect(page.getByRole("heading", { name: "Boundary decisions" }).first()).toBeVisible();
  await expect(page.getByRole("heading", { name: "Control mapping" }).first()).toBeVisible();
  await expect(page.getByText("payments.traceryx.local", { exact: true }).first()).toBeVisible();
  const publicPacketHref = await page.getByRole("link", { name: "Download safe packet" }).getAttribute("href");
  expect(publicPacketHref).toMatch(/\/api\/traceryx\/reviewer-share\/.+\/packet/);
  const publicPacketResponse = await page.request.get(publicPacketHref!);
  expect(publicPacketResponse.ok()).toBeTruthy();
  expect(publicPacketResponse.headers()["content-disposition"] ?? "").toContain("traceryx-public-review-packet-");
  const publicPacket = await publicPacketResponse.json();
  expect(publicPacket.schema).toBe("traceryx.reviewer_packet.v1");
  expect(publicPacket.shareContext).toMatchObject({
    shareId: createdShareId,
    label: createSharePayload.share.label,
    targetRole: "startup-founder",
    reviewerRubric: {
      role: "startup-founder",
      label: "Startup founder"
    },
    generatedFor: "external-review-link"
  });
  expect(publicPacket.shareContext.reviewerRubric.missingProofPrompts).toContain("Concrete VPC sidecar or inline boundary integration path for a first production agent.");
  expect(publicPacket.shareContext.tokenHash).toBeUndefined();
  expect(JSON.stringify(publicPacket.shareContext)).not.toContain("token");
  expect(publicPacket.reviewerFeedback).toEqual([]);
  expect(publicPacket.generatedFrom.reviewerCoverage.missingRoles).toContain("Startup founder");
  expect(publicPacket.generatedFrom.pendingReviewerInvitations.activeLinks).toBeGreaterThanOrEqual(2);
  expect(publicPacket.generatedFrom.pendingReviewerInvitations.respondedLinks).toBe(0);
  expect(publicPacket.generatedFrom.pendingReviewerInvitations.respondedRoles).toEqual([]);
  expect(publicPacket.generatedFrom.reviewLinkLedger).toMatchObject({
    totalLinks: 2,
    awaitingResponseLinks: 2,
    respondedLinks: 0,
    disabledLinks: 0
  });
  expect(publicPacket.generatedFrom.reviewLinkLedger.links.some((link: { shareId: string; targetRole?: string; status: string; responseRecorded: boolean; response?: unknown }) => link.shareId === createdShareId && link.targetRole === "startup-founder" && link.status === "awaiting-response" && !link.responseRecorded && link.response === undefined)).toBeTruthy();
  expect(publicPacket.reviewLoop.reviewLinkLedger.totalLinks).toBe(publicPacket.generatedFrom.reviewLinkLedger.totalLinks);
  expect(publicPacket.generatedFrom.reviewerRubrics.some((rubric: { role: string; missingProofPrompts: string[] }) => rubric.role === "startup-founder" && rubric.missingProofPrompts.includes("Concrete VPC sidecar or inline boundary integration path for a first production agent."))).toBeTruthy();
  expect(publicPacket.reviewLoop.reviewerRubrics.some((rubric: { role: string; challengeQuestions: string[] }) => rubric.role === "procurement" && rubric.challengeQuestions.includes("Which missing artifact would block procurement or legal review?"))).toBeTruthy();
  expect(publicPacket.generatedFrom.pendingReviewerInvitations.roles.some((role: { role: string; activeLinks: number; lastViewedAt?: string; latestExpiresAt?: string }) => role.role === "startup-founder" && role.activeLinks > 0 && Boolean(role.lastViewedAt) && Boolean(role.latestExpiresAt))).toBeTruthy();
  expect(publicPacket.generatedFrom.pendingReviewerInvitations.roles.some((role: { role: string; activeLinks: number; latestExpiresAt?: string }) => role.role === "ciso-buyer" && role.activeLinks > 0 && Boolean(role.latestExpiresAt))).toBeTruthy();
  expect(JSON.stringify(publicPacket.generatedFrom.pendingReviewerInvitations)).not.toContain("token");
  expect(JSON.stringify(publicPacket.generatedFrom.reviewLinkLedger)).not.toContain("token");
  expect(publicPacket.reviewLoop.pendingReviewerInvitations.activeLinks).toBe(publicPacket.generatedFrom.pendingReviewerInvitations.activeLinks);
  expect(publicPacket.reviewLoop.nextReviewerTargets.some((target: { role: string; status: string; externalSignals: number; pendingExternalLinks: number }) => target.role === "startup-founder" && target.status === "awaiting-external-response" && target.externalSignals === 0 && target.pendingExternalLinks > 0)).toBeTruthy();
  expect(publicPacket.reviewLoop.nextReviewerTargets.some((target: { role: string; status: string; requestedProof: string; pendingExternalLinks: number }) => target.role === "ciso-buyer" && target.status === "awaiting-external-response" && target.pendingExternalLinks > 0 && target.requestedProof === "Wait for the invited reviewer to approve or record concrete missing proof, or send another link if needed.")).toBeTruthy();
  expect(publicPacket.reviewLoop.humanValidationRequired).toContain("Confidential-compute attestation requires real CPU/GPU TEE hardware and attestation-gated key release before it can be claimed.");
  expect(publicPacket.reviewLoop.resolvedImprovements.some((item: { gapCategory: string; resolved: number; open: number; status: string; evidence: string }) => item.gapCategory === "compliance-mapping" && item.resolved > 0 && item.open === 0 && item.status === "resolved" && item.evidence.endsWith("no open objection remains."))).toBeTruthy();
  expect(publicPacket.reviewLoop.improvementLedger.some((item: { company?: string; objection?: string; blocker?: string; requestedProof: string; resolution: string; gapCategory?: string; status: string }) => item.company === undefined && item.objection === undefined && item.blocker === undefined && item.gapCategory === "compliance-mapping" && item.requestedProof === "Show a signed evidence packet and public verification URL." && item.resolution === resolution && item.status === "resolved")).toBeTruthy();
  expect(publicPacket.runs.some((run: { evidence?: { downloadPath?: string | null } | null }) => run.evidence?.downloadPath)).toBeFalsy();
  const externalCompany = `Outside Buyer ${testInfo.project.name}-${Date.now()}`;
  const mismatchedRoleCompany = `Mismatched Persona ${testInfo.project.name}-${Date.now()}`;
  const externalReviewToken = externalReviewHref!.split("/").pop()!;
  await expect(page.getByLabel("Reviewer role")).toHaveValue("startup-founder");
  await expect(page.getByLabel("Reviewer role")).toBeDisabled();
  await page.getByLabel("Company").fill(externalCompany);
  await page.getByLabel("Missing proof area").selectOption("integration-deployment");
  await expect(page.getByLabel("Objection priority")).toBeVisible();
  await page.getByLabel("Verdict", { exact: true }).selectOption("approve");
  await expect(page.getByLabel("Evidence area")).toBeVisible();
  await expect(page.getByLabel("Objection priority")).toHaveCount(0);
  await expect(page.getByLabel("Approval note")).toBeVisible();
  await expect(page.getByLabel("Evidence inspected")).toBeVisible();
  await expect(page.getByLabel("Evidence inspected")).toHaveValue("");
  await expect(page.getByLabel("Approval note")).toHaveValue("");
  await page.getByLabel("Readiness score", { exact: true }).fill("4");
  const publicFeedbackResponsePromise = page.waitForResponse((response) => response.url().includes(`/api/traceryx/reviewer-share/${externalReviewToken}/feedback`) && response.request().method() === "POST");
  await page.getByRole("button", { name: "Submit feedback" }).click();
  const publicFeedbackResponse = await publicFeedbackResponsePromise;
  expect(publicFeedbackResponse.ok()).toBeTruthy();
  await expect(page.getByText("Feedback recorded.")).toBeVisible({ timeout: 10_000 });
  const publicReviewReceipt = page.locator("[data-public-review-receipt]");
  await expect(publicReviewReceipt.getByText(externalCompany)).toBeVisible();
  await expect(publicReviewReceipt.getByText("Target role")).toBeVisible();
  await expect(publicReviewReceipt.getByText("startup founder", { exact: true })).toHaveCount(2);
  await expect(publicReviewReceipt.getByText("approve")).toBeVisible();
  await expect(publicReviewReceipt.getByText("4/5")).toBeVisible();
  await expect(publicReviewReceipt.getByText("external review")).toBeVisible();
  await expect(page.getByRole("button", { name: "Feedback submitted" })).toBeDisabled();
  await page.reload();
  await expect(page.getByText("Feedback already recorded for this review link.")).toBeVisible();
  await expect(page.getByRole("button", { name: "Feedback submitted" })).toBeDisabled();
  await expect(page.locator("[data-public-review-prompt-actions]")).toHaveCount(0);
  const reloadedPublicReviewReceipt = page.locator("[data-public-review-receipt]");
  await expect(reloadedPublicReviewReceipt.getByText(externalCompany)).toBeVisible();
  await expect(reloadedPublicReviewReceipt.getByText("approve")).toBeVisible();
  await expect(reloadedPublicReviewReceipt.getByText("4/5")).toBeVisible();
  const duplicateFeedbackResponse = await page.request.post(`/api/traceryx/reviewer-share/${externalReviewToken}/feedback`, {
    data: {
      role: "procurement",
      company: mismatchedRoleCompany,
      gapCategory: "runtime-evidence",
      blocker: "",
      requestedProof: "",
      priority: "medium",
      verdict: "approve",
      readinessScore: 5
    }
  });
  expect(duplicateFeedbackResponse.status()).toBe(409);
  expect((await duplicateFeedbackResponse.json()).error).toBe("This review link already has a recorded response.");
  const tamperedRoleShareResponse = await page.request.post("/api/traceryx/reviewer-share", {
    data: {
      label: `Tampered startup persona ${testInfo.project.name}-${Date.now()}`,
      targetRole: "startup-founder",
      expiresInDays: 14
    }
  });
  expect(tamperedRoleShareResponse.ok()).toBeTruthy();
  const tamperedRoleSharePayload = await tamperedRoleShareResponse.json();
  const tamperedRoleToken = tamperedRoleSharePayload.reviewPath.split("/").pop();
  const tamperedRoleResponse = await page.request.post(`/api/traceryx/reviewer-share/${tamperedRoleToken}/feedback`, {
    data: {
      role: "procurement",
      company: mismatchedRoleCompany,
      gapCategory: "runtime-evidence",
      blocker: "",
      requestedProof: "",
      priority: "medium",
      verdict: "approve",
      readinessScore: 5
    }
  });
  expect(tamperedRoleResponse.ok()).toBeTruthy();
  const tamperedRolePayload = await tamperedRoleResponse.json();
  expect(tamperedRolePayload.receipt.role).toBe("startup-founder");
  expect(tamperedRolePayload.receipt.targetRole).toBe("startup-founder");
  const packetAfterExternalFeedback = await (await page.request.get("/api/traceryx/reviewer-packet")).json();
  expect(packetAfterExternalFeedback.generatedFrom.openReviewSignals).toBeGreaterThan(0);
  expect(packetAfterExternalFeedback.generatedFrom.openFeedback).toBe(packetAfterExternalFeedback.generatedFrom.openReviewSignals);
  expect(packetAfterExternalFeedback.generatedFrom.openReviewerObjections).toBe(0);
  expect(packetAfterExternalFeedback.generatedFrom.reviewerSignal.approvalCount).toBeGreaterThan(0);
  expect(packetAfterExternalFeedback.generatedFrom.missingProofThemes.some((theme: { category: string }) => theme.category === "integration-deployment")).toBeFalsy();
  expect(packetAfterExternalFeedback.reviewLoop.openObjections).toBe(0);
  expect(packetAfterExternalFeedback.reviewLoop.openFeedback).toBe(packetAfterExternalFeedback.reviewLoop.openObjections);
  expect(packetAfterExternalFeedback.reviewLoop.status).toBe("ready-for-next-review");
  expect(packetAfterExternalFeedback.generatedFrom.reviewerCoverage.coveredRoles).toBeGreaterThan(1);
  expect(packetAfterExternalFeedback.generatedFrom.reviewerCoverage.externalCoveredRoles).toBeGreaterThan(0);
  expect(packetAfterExternalFeedback.generatedFrom.reviewerCoverage.missingExternalRoles).not.toContain("Startup founder");
  expect(packetAfterExternalFeedback.generatedFrom.reviewerCoverage.roles.some((role: { role: string; approvals: number; external: number; status: string }) => role.role === "startup-founder" && role.approvals > 1 && role.external > 1 && role.status === "covered")).toBeTruthy();
  expect(packetAfterExternalFeedback.generatedFrom.reviewerCoverage.roles.some((role: { role: string; external: number }) => role.role === "procurement" && role.external === 0)).toBeTruthy();
  expect(packetAfterExternalFeedback.generatedFrom.pendingReviewerInvitations.roles.some((role: { role: string }) => role.role === "startup-founder")).toBeFalsy();
  expect(packetAfterExternalFeedback.generatedFrom.pendingReviewerInvitations.roles.some((role: { role: string; activeLinks: number }) => role.role === "ciso-buyer" && role.activeLinks === 1)).toBeTruthy();
  expect(packetAfterExternalFeedback.generatedFrom.pendingReviewerInvitations.respondedLinks).toBe(2);
  expect(packetAfterExternalFeedback.generatedFrom.pendingReviewerInvitations.respondedRoles.some((role: { role: string; respondedLinks: number; responses: number; lastRespondedAt?: string }) => role.role === "startup-founder" && role.respondedLinks === 2 && role.responses === 2 && Boolean(role.lastRespondedAt))).toBeTruthy();
  expect(packetAfterExternalFeedback.reviewLoop.pendingReviewerInvitations.respondedLinks).toBe(packetAfterExternalFeedback.generatedFrom.pendingReviewerInvitations.respondedLinks);
  expect(packetAfterExternalFeedback.generatedFrom.reviewLinkLedger).toMatchObject({
    totalLinks: 3,
    awaitingResponseLinks: 1,
    respondedLinks: 2,
    disabledLinks: 0
  });
  expect(packetAfterExternalFeedback.generatedFrom.reviewLinkLedger.links.some((link: { shareId: string; status: string; responseRecorded: boolean; response?: { company?: string; verdict?: string; readinessScore?: number } }) => link.shareId === createdShareId && link.status === "responded" && link.responseRecorded && link.response?.company === externalCompany && link.response.verdict === "approve" && link.response.readinessScore === 4)).toBeTruthy();
  expect(packetAfterExternalFeedback.reviewLoop.reviewLinkLedger.respondedLinks).toBe(2);
  expect(JSON.stringify(packetAfterExternalFeedback.generatedFrom.reviewLinkLedger)).not.toContain("token");
  expect(packetAfterExternalFeedback.reviewLoop.nextReviewerTargets.some((target: { role: string }) => target.role === "startup-founder")).toBeFalsy();
  expect(packetAfterExternalFeedback.reviewLoop.nextReviewerTargets.some((target: { role: string; status: string; pendingExternalLinks: number }) => target.role === "ciso-buyer" && target.status === "awaiting-external-response" && target.pendingExternalLinks === 1)).toBeTruthy();
  expect(packetAfterExternalFeedback.reviewerFeedback.some((item: { company: string; source?: string; targetRole?: string; gapCategory?: string; verdict?: string; readinessScore?: number; objection?: string; blocker?: string; requestedProof?: string; priority?: string }) => item.company === externalCompany && item.source === "external-review" && item.targetRole === "startup-founder" && item.gapCategory === "integration-deployment" && item.verdict === "approve" && item.readinessScore === 4 && item.priority === "medium" && item.objection === "Approved after reviewing the external TracerYX evidence." && item.blocker === item.objection && item.requestedProof === "Reviewer reported no blocking missing proof in this review round.")).toBeTruthy();
  expect(packetAfterExternalFeedback.reviewerFeedback.some((item: { role: string; company: string; source?: string; targetRole?: string; verdict?: string; readinessScore?: number }) => item.company === mismatchedRoleCompany && item.source === "external-review" && item.role === "startup-founder" && item.targetRole === "startup-founder" && item.verdict === "approve" && item.readinessScore === 5)).toBeTruthy();
  const approvedFeedbackShareResponse = await page.request.post("/api/traceryx/reviewer-share");
  expect(approvedFeedbackShareResponse.ok()).toBeTruthy();
  const highNeedsChangesResponse = await page.request.post("/api/traceryx/reviewer-feedback", {
    data: {
      role: "startup-founder",
      company: `Startup Review ${testInfo.project.name}-${Date.now()}`,
      gapCategory: "integration-deployment",
      blocker: "Need a clearer VPC sidecar deployment path before sending another review round.",
      requestedProof: "Show deployment controls and observability integration details.",
      priority: "high",
      verdict: "needs-changes",
      readinessScore: 2
    }
  });
  expect(highNeedsChangesResponse.ok()).toBeTruthy();
  const highNeedsChangesPayload = await highNeedsChangesResponse.json();
  const blockedByHighFeedbackResponse = await page.request.post("/api/traceryx/reviewer-share");
  expect(blockedByHighFeedbackResponse.status()).toBe(409);
  const blockedByHighFeedbackPayload = await blockedByHighFeedbackResponse.json();
  expect(blockedByHighFeedbackPayload.checklist.some((item: { id: string; status: string }) => item.id === "substantive-objections" && item.status === "missing")).toBeTruthy();
  const packetWithHighFeedback = await (await page.request.get("/api/traceryx/reviewer-packet")).json();
  expect(packetWithHighFeedback.generatedFrom.missingProofThemes.some((theme: { category: string; total: number; open: number }) => theme.category === "integration-deployment" && theme.total > 0 && theme.open > 0)).toBeTruthy();
  expect(packetWithHighFeedback.reviewLoop.openObjections).toBeGreaterThan(0);
  expect(packetWithHighFeedback.reviewLoop.openFeedback).toBe(packetWithHighFeedback.reviewLoop.openObjections);
  const resolvedHighFeedbackResponse = await page.request.patch("/api/traceryx/reviewer-feedback", {
    data: {
      id: highNeedsChangesPayload.feedback.id,
      status: "resolved",
      resolution: "Added deployment controls to the reviewer packet and marked remaining environment proof as human-only."
    }
  });
  expect(resolvedHighFeedbackResponse.ok()).toBeTruthy();
  const criticalFeedbackResponse = await page.request.post("/api/traceryx/reviewer-feedback", {
    data: {
      role: "procurement",
      company: `Procurement Gate ${testInfo.project.name}-${Date.now()}`,
      gapCategory: "confidential-compute",
      blocker: "Need real CPU and GPU TEE attestation before procurement approval.",
      requestedProof: "Attach a real attestation report and attestation-gated key release evidence.",
      priority: "critical",
      verdict: "blocked",
      readinessScore: 1
    }
  });
  expect(criticalFeedbackResponse.ok()).toBeTruthy();
  const criticalFeedbackPayload = await criticalFeedbackResponse.json();
  const emptyResolutionResponse = await page.request.patch("/api/traceryx/reviewer-feedback", {
    data: { id: criticalFeedbackPayload.feedback.id, status: "resolved" }
  });
  expect(emptyResolutionResponse.status()).toBe(400);
  const blockedShareResponse = await page.request.post("/api/traceryx/reviewer-share");
  expect(blockedShareResponse.status()).toBe(409);
  const blockedSharePayload = await blockedShareResponse.json();
  expect(blockedSharePayload.checklist.some((item: { id: string; status: string }) => item.id === "substantive-objections" && item.status === "missing")).toBeTruthy();
  const packetWithCriticalFeedback = await (await page.request.get("/api/traceryx/reviewer-packet")).json();
  expect(packetWithCriticalFeedback.reviewLoop.status).toBe("blocked-by-reviewer-feedback");
  expect(packetWithCriticalFeedback.reviewLoop.readyForNextExternalReview).toBe(false);
  expect(packetWithCriticalFeedback.reviewLoop.criticalOpenObjections).toBeGreaterThan(0);
  expect(packetWithCriticalFeedback.reviewLoop.nextActions.some((action: { priority: string; gapCategory?: string }) => action.priority === "critical" && action.gapCategory === "confidential-compute")).toBeTruthy();
  const resolvedCriticalResponse = await page.request.patch("/api/traceryx/reviewer-feedback", {
    data: {
      id: criticalFeedbackPayload.feedback.id,
      status: "resolved",
      resolution: "Documented as a human-only confidential-compute milestone until real TEE hardware is provisioned."
    }
  });
  expect(resolvedCriticalResponse.ok()).toBeTruthy();
  const shareAfterResolutionResponse = await page.request.post("/api/traceryx/reviewer-share");
  expect(shareAfterResolutionResponse.ok()).toBeTruthy();

  await page.goto("/runtime/dashboard");
  await expect(page.getByText("5 review signal(s), 2 approval(s), 0 open objection(s), 2.8/5 average score.")).toBeVisible();
  await expect(page.getByText("1/5 external roles covered")).toBeVisible();
  await expect(page.locator('[data-dashboard-reviewer-target="startup-founder"]')).toHaveCount(0);
  await expect(page.locator('[data-dashboard-reviewer-target="procurement"]').getByText("needs external review", { exact: true })).toBeVisible();
  await expect(page.locator('[data-dashboard-resolved-improvement="confidential-compute"]').getByText("1 resolved / 0 open")).toBeVisible();
  const externalFeedbackCard = page.locator("[data-feedback-id]").filter({ hasText: externalCompany });
  await expect(externalFeedbackCard.getByText("Source: external review")).toBeVisible();
  await expect(externalFeedbackCard.getByText("Target: Startup founder")).toBeVisible();
  const shareSummary = page.locator("[data-dashboard-share-summary]");
  await expect(shareSummary.getByText("5 review links tracked")).toBeVisible();
  await expect(shareSummary.getByText("3 without response")).toBeVisible();
  await expect(shareSummary.getByText("2 responded")).toBeVisible();
  await expect(page.locator("[data-share-id]")).toHaveCount(5);
  const createdShareAfterReload = page.locator(`[data-share-id="${createdShareId}"]`);
  await expect(createdShareAfterReload).toBeVisible();
  await expect(createdShareAfterReload.getByText("Responded")).toBeVisible();
  await expect(createdShareAfterReload.locator(`[data-dashboard-share-response="${createdShareId}"]`).getByText(`Response recorded by ${externalCompany} - approve - 4/5`)).toBeVisible();
  const disableShareResponsePromise = page.waitForResponse((response) => response.url().includes("/api/traceryx/reviewer-share") && response.request().method() === "PATCH");
  await createdShareAfterReload.getByRole("button", { name: "Disable review link" }).click();
  const disableShareResponse = await disableShareResponsePromise;
  expect(disableShareResponse.ok()).toBeTruthy();
  const disabledSharePayload = await disableShareResponse.json();
  expect(disabledSharePayload.share.id).toBe(createdShareId);
  expect(disabledSharePayload.share.disabledAt).toBeTruthy();
  await expect(createdShareAfterReload.getByText("Disabled").first()).toBeVisible();
  await expect(shareSummary.getByText("1 disabled")).toBeVisible();
  const disabledShareList = await (await page.request.get("/api/traceryx/reviewer-share")).json();
  const disabledShare = disabledShareList.shares.find((share: { id: string }) => share.id === createdShareId);
  expect(disabledShare.tokenHash).toBeUndefined();
  expect(disabledShare.disabledAt).toBeTruthy();
  const disabledPublicPacketResponse = await page.request.get(publicPacketHref!);
  expect(disabledPublicPacketResponse.status()).toBe(404);
  const disabledReviewResponse = await page.goto(externalReviewHref!);
  expect(disabledReviewResponse?.status()).toBe(404);

  await page.goto(verifyHref!);
  await expect(page).toHaveURL(/\/runtime\/verify\//);
  await expect(page.getByRole("heading", { name: "Evidence packet verified" })).toBeVisible();
  await expect(page.getByText("Ed25519", { exact: true })).toBeVisible();
});

test("runtime trust page exposes public key and honest TEE roadmap", async ({ page }) => {
  await page.goto("/runtime/trust");
  await expect(page.getByRole("heading", { name: "Signing public key" })).toBeVisible();
  await expect(page.getByText("BEGIN PUBLIC KEY")).toBeVisible();
  await expect(page.getByRole("heading", { name: "Confidential-compute target architecture" })).toBeVisible();
  await expect(page.getByText("Current builds do not fabricate attestation reports.")).toBeVisible();
});
