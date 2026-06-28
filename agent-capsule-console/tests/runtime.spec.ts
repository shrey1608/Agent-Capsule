import { expect, test } from "@playwright/test";

test("runtime marketing page is separate from the local review console", async ({ page }) => {
  await page.goto("/runtime");
  await expect(page.getByRole("heading", { level: 1, name: "TracerYX" })).toBeVisible();
  await expect(page.getByText("Keep your observability stack. Add the security plane.")).toBeVisible();
  await expect(page.getByText("Marketing visuals read only from persisted runtime runs.")).toBeVisible();
  await expect(page.getByRole("link", { name: /Trust page/ })).toBeVisible();
});

test("runtime user can run an agent and verify signed evidence", async ({ page }, testInfo) => {
  const email = `runtime-${testInfo.project.name}-${Date.now()}@example.com`;
  const company = `Acme Agent Platform ${testInfo.project.name}-${Date.now()}`;
  const resolution = `Added external review links and signed packet export for ${testInfo.project.name}.`;

  await page.goto("/runtime/signup");
  await page.getByLabel("Name").fill("Runtime Reviewer");
  await page.getByLabel("Email").fill(email);
  await page.getByLabel("Password").fill("runtime-password");
  await page.getByRole("button", { name: /Create workspace/ }).click();

  await expect(page).toHaveURL(/\/runtime\/dashboard/);
  await expect(page.getByRole("heading", { name: /Watch, contain, and prove/ })).toBeVisible();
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

  await page.getByLabel("Company").fill(company);
  await page.getByLabel("Blocker").fill("Need proof that blocked tool calls are persisted for security review.");
  await page.getByLabel("Requested proof").fill("Show a signed evidence packet and public verification URL.");
  await page.getByLabel("Verdict", { exact: true }).selectOption("blocked");
  await page.getByLabel("Readiness score", { exact: true }).fill("2");
  const saveFeedbackResponsePromise = page.waitForResponse((response) => response.url().includes("/api/traceryx/reviewer-feedback") && response.request().method() === "POST");
  await page.getByRole("button", { name: "Save reviewer blocker" }).click();
  const saveFeedbackResponse = await saveFeedbackResponsePromise;
  expect(saveFeedbackResponse.ok()).toBeTruthy();
  const saveFeedbackPayload = await saveFeedbackResponse.json();
  expect(saveFeedbackPayload.feedback.company).toBe(company);
  expect(saveFeedbackPayload.feedback.verdict).toBe("blocked");
  expect(saveFeedbackPayload.feedback.readinessScore).toBe(2);
  const savedFeedback = page.locator(`[data-feedback-id="${saveFeedbackPayload.feedback.id}"]`);
  await expect(savedFeedback.getByText(company)).toBeVisible();
  await savedFeedback.getByPlaceholder("Resolution note").fill(resolution);
  await savedFeedback.getByRole("button", { name: "Mark resolved" }).click();
  await expect(savedFeedback.getByText(`Resolution: ${resolution}`)).toBeVisible();
  await expect(page.getByRole("link", { name: "Download reviewer packet" })).toBeVisible();
  const reviewerPacketResponse = await page.request.get("/api/traceryx/reviewer-packet");
  expect(reviewerPacketResponse.ok()).toBeTruthy();
  const reviewerPacket = await reviewerPacketResponse.json();
  expect(reviewerPacket.schema).toBe("traceryx.reviewer_packet.v1");
  expect(reviewerPacket.generatedFrom.runs).toBeGreaterThan(1);
  expect(reviewerPacket.generatedFrom.resolvedFeedback).toBeGreaterThan(0);
  expect(reviewerPacket.generatedFrom.reviewerSignal.blockedCount).toBeGreaterThan(0);
  expect(reviewerPacket.generatedFrom.reviewerSignal.averageReadinessScore).toBeGreaterThan(0);
  expect(reviewerPacket.generatedFrom.scenarioCoverage.allowedRuns).toBeGreaterThan(0);
  expect(reviewerPacket.generatedFrom.scenarioCoverage.containmentRuns).toBeGreaterThan(0);
  expect(reviewerPacket.generatedFrom.launchChecklist.every((item: { status: string }) => item.status === "ready")).toBeTruthy();
  expect(reviewerPacket.runs[0].evidence.publicVerifyPath).toMatch(/\/runtime\/verify\//);
  expect(reviewerPacket.reviewerFeedback.some((item: { company: string; status: string; resolution?: string; verdict?: string; readinessScore?: number }) => item.company === company && item.status === "resolved" && item.resolution === resolution && item.verdict === "blocked" && item.readinessScore === 2)).toBeTruthy();
  expect(reviewerPacket.humanOnlyGaps).toContain("A published SOC 2 Type II report is not claimed by this runtime packet.");
  const verifyHref = await page.getByRole("link", { name: /Public verify/ }).getAttribute("href");
  await page.getByRole("button", { name: "Create external review link" }).click();
  const externalReviewLink = page.getByRole("link", { name: "Open external review link" }).first();
  await expect(externalReviewLink).toBeVisible();
  const externalReviewHref = await externalReviewLink.getAttribute("href");
  expect(externalReviewHref).toMatch(/\/runtime\/review\//);
  const shareList = await (await page.request.get("/api/traceryx/reviewer-share")).json();
  expect(shareList.shares[0].tokenHash).toBeUndefined();
  await page.goto(externalReviewHref!);
  await expect(page.getByRole("heading", { name: "External TracerYX review" })).toBeVisible();
  await expect(page.getByText("Allowed run").first()).toBeVisible();
  await expect(page.getByText("Containment run").first()).toBeVisible();
  const externalCompany = `Outside Buyer ${testInfo.project.name}-${Date.now()}`;
  await page.getByLabel("Company").fill(externalCompany);
  await page.getByLabel("Blocker").fill("Need the review link to work without an internal dashboard login.");
  await page.getByLabel("Requested proof").fill("Public review page and signed evidence verification.");
  await page.getByLabel("Verdict", { exact: true }).selectOption("approve");
  await page.getByLabel("Readiness score", { exact: true }).fill("4");
  await page.getByRole("button", { name: "Submit feedback" }).click();
  await expect(page.getByText("Feedback recorded.")).toBeVisible();
  const packetAfterExternalFeedback = await (await page.request.get("/api/traceryx/reviewer-packet")).json();
  expect(packetAfterExternalFeedback.generatedFrom.reviewerSignal.approvalCount).toBeGreaterThan(0);
  expect(packetAfterExternalFeedback.reviewerFeedback.some((item: { company: string; source?: string; verdict?: string; readinessScore?: number }) => item.company === externalCompany && item.source === "external-review" && item.verdict === "approve" && item.readinessScore === 4)).toBeTruthy();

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
