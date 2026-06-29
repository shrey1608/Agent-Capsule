import { mkdir, readFile, rename, rm, writeFile } from "node:fs/promises";
import path from "node:path";

import { generateEd25519KeyPair, id, randomToken, sha256 } from "@/lib/traceryx/crypto";
import { defaultPolicy } from "@/lib/traceryx/policy";
import type { EvidencePacket, ReviewerFeedback, ReviewerRole, ReviewerShare, RuntimeData, RuntimeRun, RuntimeUser } from "@/lib/traceryx/types";
import type { BoundaryPolicy } from "@/lib/traceryx/types";

let queue: Promise<unknown> = Promise.resolve();

export class ReviewerShareAlreadyRespondedError extends Error {
  constructor() {
    super("This review link already has a recorded response.");
    this.name = "ReviewerShareAlreadyRespondedError";
  }
}

function now() {
  return new Date().toISOString();
}

function dataPath() {
  const namespace = (process.env.TRACERYX_RUNTIME_DATA_NAMESPACE ?? "default").replace(/[^a-z0-9._-]/gi, "_");
  const dir = path.join(/*turbopackIgnore: true*/ process.cwd(), ".traceryx-runtime", namespace);
  return { dir, file: path.join(/*turbopackIgnore: true*/ dir, "data.json") };
}

function sleep(ms: number) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function isNodeError(error: unknown): error is NodeJS.ErrnoException {
  return error instanceof Error && "code" in error;
}

async function initialData(): Promise<RuntimeData> {
  const key = generateEd25519KeyPair();
  return {
    users: [],
    organizations: [
      {
        id: "org_default",
        name: "TracerYX Evaluation Org",
        policy: defaultPolicy,
        createdAt: now()
      }
    ],
    runs: [],
    evidencePackets: [],
    reviewerFeedback: [],
    reviewerShares: [],
    signingKey: {
      keyId: "traceryx-ed25519-local",
      publicKeyPem: key.publicKeyPem,
      privateKeyPem: key.privateKeyPem,
      createdAt: now()
    }
  };
}

function normalizeRuntimeData(data: RuntimeData): RuntimeData {
  return {
    ...data,
    users: data.users ?? [],
    organizations: data.organizations?.length
      ? data.organizations
      : [{
          id: "org_default",
          name: "TracerYX Evaluation Org",
          policy: defaultPolicy,
          createdAt: now()
        }],
    runs: data.runs ?? [],
    evidencePackets: data.evidencePackets ?? [],
    reviewerFeedback: data.reviewerFeedback ?? [],
    reviewerShares: data.reviewerShares ?? []
  };
}

async function acquireDataLock(dir: string) {
  const lockDir = path.join(/*turbopackIgnore: true*/ dir, ".data.lock");
  const startedAt = Date.now();
  while (true) {
    try {
      await mkdir(/*turbopackIgnore: true*/ lockDir);
      return async () => {
        await rm(/*turbopackIgnore: true*/ lockDir, { recursive: true, force: true });
      };
    } catch (error) {
      if (!isNodeError(error) || error.code !== "EEXIST") throw error;
      if (Date.now() - startedAt > 15_000) throw new Error("Timed out waiting for the TracerYX runtime data lock.");
      await sleep(25);
    }
  }
}

async function withDataLock<T>(work: (paths: ReturnType<typeof dataPath>) => Promise<T>) {
  const paths = dataPath();
  await mkdir(paths.dir, { recursive: true });
  const release = await acquireDataLock(paths.dir);
  try {
    return await work(paths);
  } finally {
    await release();
  }
}

async function ensureDataFileUnlocked(paths: ReturnType<typeof dataPath>) {
  try {
    await readFile(/*turbopackIgnore: true*/ paths.file, "utf8");
  } catch (error) {
    if (!isNodeError(error) || error.code !== "ENOENT") throw error;
    await writeRuntimeDataUnlocked(await initialData(), paths);
  }
}

async function readRuntimeDataUnlocked(paths: ReturnType<typeof dataPath>): Promise<RuntimeData> {
  await ensureDataFileUnlocked(paths);
  return normalizeRuntimeData(JSON.parse(await readFile(/*turbopackIgnore: true*/ paths.file, "utf8")) as RuntimeData);
}

async function writeRuntimeDataUnlocked(data: RuntimeData, paths: ReturnType<typeof dataPath>) {
  const tmpFile = path.join(
    /*turbopackIgnore: true*/ paths.dir,
    `data.${process.pid}.${Date.now()}.${Math.random().toString(16).slice(2)}.tmp`
  );
  await writeFile(/*turbopackIgnore: true*/ tmpFile, JSON.stringify(data, null, 2));
  await rename(/*turbopackIgnore: true*/ tmpFile, /*turbopackIgnore: true*/ paths.file);
}

export async function readRuntimeData(): Promise<RuntimeData> {
  return withDataLock((paths) => readRuntimeDataUnlocked(paths));
}

export async function mutateRuntimeData<T>(mutator: (data: RuntimeData) => T | Promise<T>) {
  const next = queue.then(async () => {
    return withDataLock(async (paths) => {
      const data = await readRuntimeDataUnlocked(paths);
      const result = await mutator(data);
      await writeRuntimeDataUnlocked(data, paths);
      return result;
    });
  });
  queue = next.catch(() => undefined);
  return next;
}

export async function createRuntimeUser(input: { email: string; name: string; passwordHash: string }) {
  return mutateRuntimeData<RuntimeUser>((data) => {
    const email = input.email.trim().toLowerCase();
    if (data.users.some((user) => user.email === email)) throw new Error("A user with that email already exists.");
    const createdAt = now();
    const workspaceName = input.name.trim() || email.split("@")[0];
    const organization = {
      id: id("org"),
      name: `${workspaceName} Workspace`,
      policy: structuredClone(defaultPolicy),
      createdAt
    };
    const user: RuntimeUser = {
      id: id("usr"),
      orgId: organization.id,
      email,
      name: workspaceName,
      passwordHash: input.passwordHash,
      createdAt
    };
    data.organizations.push(organization);
    data.users.push(user);
    return user;
  });
}

export async function findRuntimeUserByEmail(email: string) {
  const data = await readRuntimeData();
  return data.users.find((user) => user.email === email.trim().toLowerCase()) ?? null;
}

export async function findRuntimeUserById(userId: string) {
  const data = await readRuntimeData();
  return data.users.find((user) => user.id === userId) ?? null;
}

export async function getRuntimeOrganization(orgId = "org_default") {
  const data = await readRuntimeData();
  return data.organizations.find((org) => org.id === orgId) ?? data.organizations[0];
}

export async function updateRuntimePolicy(orgId: string, policy: BoundaryPolicy) {
  await mutateRuntimeData((data) => {
    const org = data.organizations.find((organization) => organization.id === orgId);
    if (!org) throw new Error("Organization not found.");
    org.policy = policy;
  });
}

export async function listRuntimeRuns(orgId: string) {
  const data = await readRuntimeData();
  return data.runs.filter((run) => run.orgId === orgId).sort((a, b) => b.createdAt.localeCompare(a.createdAt));
}

export async function getLatestRuntimeRun() {
  const data = await readRuntimeData();
  return [...data.runs].sort((a, b) => b.createdAt.localeCompare(a.createdAt))[0] ?? null;
}

export async function getRuntimeRun(runId: string) {
  const data = await readRuntimeData();
  return data.runs.find((run) => run.id === runId) ?? null;
}

export async function saveRuntimeRun(run: RuntimeRun) {
  await mutateRuntimeData((data) => {
    const index = data.runs.findIndex((existing) => existing.id === run.id);
    if (index >= 0) data.runs[index] = run;
    else data.runs.unshift(run);
  });
}

export async function listEvidencePackets(orgId: string) {
  const data = await readRuntimeData();
  return data.evidencePackets.filter((packet) => packet.orgId === orgId).sort((a, b) => b.createdAt.localeCompare(a.createdAt));
}

export async function getEvidencePacket(packetId: string) {
  const data = await readRuntimeData();
  return data.evidencePackets.find((packet) => packet.id === packetId) ?? null;
}

export async function saveEvidencePacket(packet: EvidencePacket) {
  await mutateRuntimeData((data) => {
    const index = data.evidencePackets.findIndex((existing) => existing.id === packet.id);
    if (index >= 0) data.evidencePackets[index] = packet;
    else data.evidencePackets.unshift(packet);
    const run = data.runs.find((existing) => existing.id === packet.runId);
    if (run) run.evidencePacketId = packet.id;
  });
}

export async function listReviewerFeedback(orgId: string) {
  const data = await readRuntimeData();
  return data.reviewerFeedback.filter((item) => item.orgId === orgId).sort((a, b) => b.createdAt.localeCompare(a.createdAt));
}

export async function saveReviewerFeedback(feedback: ReviewerFeedback) {
  await mutateRuntimeData((data) => {
    data.reviewerFeedback.unshift(feedback);
  });
}

export async function updateReviewerFeedback(input: {
  orgId: string;
  feedbackId: string;
  status: ReviewerFeedback["status"];
  resolution?: string;
}) {
  return mutateRuntimeData<ReviewerFeedback | null>((data) => {
    const feedback = data.reviewerFeedback.find((item) => item.orgId === input.orgId && item.id === input.feedbackId);
    if (!feedback) return null;
    const updatedAt = now();
    const resolution = input.resolution?.trim() || feedback.resolution?.trim() || "";
    if (input.status === "resolved" && resolution.length < 8) {
      throw new Error("A resolution note is required before closing reviewer feedback.");
    }
    feedback.status = input.status;
    feedback.resolution = resolution || feedback.resolution;
    feedback.updatedAt = updatedAt;
    feedback.resolvedAt = input.status === "resolved" ? updatedAt : undefined;
    return feedback;
  });
}

export async function listReviewerShares(orgId: string) {
  const data = await readRuntimeData();
  return data.reviewerShares.filter((share) => share.orgId === orgId).sort((a, b) => b.createdAt.localeCompare(a.createdAt));
}

export async function disableReviewerShare(input: { orgId: string; shareId: string }) {
  return mutateRuntimeData<ReviewerShare | null>((data) => {
    const share = data.reviewerShares.find((item) => item.orgId === input.orgId && item.id === input.shareId);
    if (!share) return null;
    share.disabledAt = share.disabledAt ?? now();
    return share;
  });
}

export async function createReviewerShare(input: {
  orgId: string;
  createdByUserId: string;
  label?: string;
  targetRole?: ReviewerRole;
  expiresInDays?: number;
}) {
  const token = randomToken();
  const share = await mutateRuntimeData<ReviewerShare>((data) => {
    const createdAt = now();
    const expiresInDays = Math.min(Math.max(input.expiresInDays ?? 14, 1), 90);
    const reviewerShare: ReviewerShare = {
      id: id("shr"),
      orgId: input.orgId,
      createdByUserId: input.createdByUserId,
      label: input.label?.trim() || `External review ${createdAt.slice(0, 10)}`,
      tokenHash: sha256(token),
      targetRole: input.targetRole,
      createdAt,
      expiresAt: new Date(Date.now() + expiresInDays * 24 * 60 * 60 * 1000).toISOString()
    };
    data.reviewerShares.unshift(reviewerShare);
    return reviewerShare;
  });
  return { share, token };
}

function isReviewerShareActive(share: ReviewerShare) {
  return !share.disabledAt && Date.parse(share.expiresAt) > Date.now();
}

export async function getReviewerShareByToken(token: string) {
  const data = await readRuntimeData();
  const tokenHash = sha256(token);
  return data.reviewerShares.find((share) => share.tokenHash === tokenHash && isReviewerShareActive(share)) ?? null;
}

export async function recordReviewerShareView(shareId: string) {
  await mutateRuntimeData((data) => {
    const share = data.reviewerShares.find((item) => item.id === shareId);
    if (share) share.lastViewedAt = now();
  });
}

export async function saveExternalReviewerFeedback(token: string, input: {
  role: ReviewerRole;
  company: string;
  gapCategory?: ReviewerFeedback["gapCategory"];
  blocker: string;
  requestedProof: string;
  priority: ReviewerFeedback["priority"];
  verdict?: ReviewerFeedback["verdict"];
  readinessScore?: number;
}) {
  return mutateRuntimeData<ReviewerFeedback | null>((data) => {
    const share = data.reviewerShares.find((item) => item.tokenHash === sha256(token) && isReviewerShareActive(item));
    if (!share) return null;
    if (data.reviewerFeedback.some((item) => item.shareId === share.id)) throw new ReviewerShareAlreadyRespondedError();
    share.lastViewedAt = now();
    const role = share.targetRole ?? input.role;
    const feedback: ReviewerFeedback = {
      id: id("fb"),
      orgId: share.orgId,
      userId: `external:${share.id}`,
      shareId: share.id,
      source: "external-review",
      targetRole: share.targetRole,
      role,
      company: input.company,
      gapCategory: input.gapCategory ?? "runtime-evidence",
      blocker: input.blocker,
      requestedProof: input.requestedProof,
      priority: input.priority,
      verdict: input.verdict ?? "needs-changes",
      readinessScore: input.readinessScore ?? 3,
      status: "open",
      createdAt: now()
    };
    data.reviewerFeedback.unshift(feedback);
    return feedback;
  });
}

export async function getRuntimeSigningKey() {
  const data = await readRuntimeData();
  return data.signingKey;
}
