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
  await page.getByLabel("Company").fill(company);
  await page.getByLabel("Blocker").fill("Need proof that blocked tool calls are persisted for security review.");
  await page.getByLabel("Requested proof").fill("Show a signed evidence packet and public verification URL.");
  await page.getByRole("button", { name: "Save reviewer blocker" }).click();
  await expect(page.getByText(company).first()).toBeVisible();
  await expect(page.getByRole("link", { name: "Download reviewer packet" })).toBeVisible();
  const reviewerPacketResponse = await page.request.get("/api/traceryx/reviewer-packet");
  expect(reviewerPacketResponse.ok()).toBeTruthy();
  const reviewerPacket = await reviewerPacketResponse.json();
  expect(reviewerPacket.schema).toBe("traceryx.reviewer_packet.v1");
  expect(reviewerPacket.generatedFrom.runs).toBeGreaterThan(0);
  expect(reviewerPacket.runs[0].evidence.publicVerifyPath).toMatch(/\/runtime\/verify\//);
  expect(reviewerPacket.reviewerFeedback.some((item: { company: string }) => item.company === company)).toBeTruthy();
  expect(reviewerPacket.humanOnlyGaps).toContain("A published SOC 2 Type II report is not claimed by this runtime packet.");

  await page.getByRole("link", { name: /Public verify/ }).click();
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
