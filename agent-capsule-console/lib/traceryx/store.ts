import { mkdir, readFile, rename, rm, writeFile } from "node:fs/promises";
import path from "node:path";

import { generateEd25519KeyPair, id } from "@/lib/traceryx/crypto";
import { defaultPolicy } from "@/lib/traceryx/policy";
import type { EvidencePacket, ReviewerFeedback, RuntimeData, RuntimeRun, RuntimeUser } from "@/lib/traceryx/types";
import type { BoundaryPolicy } from "@/lib/traceryx/types";

let queue: Promise<unknown> = Promise.resolve();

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
    reviewerFeedback: data.reviewerFeedback ?? []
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
    const user: RuntimeUser = {
      id: id("usr"),
      orgId: data.organizations[0].id,
      email,
      name: input.name.trim() || email.split("@")[0],
      passwordHash: input.passwordHash,
      createdAt: now()
    };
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

export async function getRuntimeSigningKey() {
  const data = await readRuntimeData();
  return data.signingKey;
}
