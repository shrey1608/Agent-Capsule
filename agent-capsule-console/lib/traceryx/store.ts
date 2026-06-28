import { mkdir, readFile, writeFile } from "node:fs/promises";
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

async function ensureDataFile() {
  const paths = dataPath();
  await mkdir(paths.dir, { recursive: true });
  try {
    await readFile(/*turbopackIgnore: true*/ paths.file, "utf8");
  } catch {
    await writeFile(/*turbopackIgnore: true*/ paths.file, JSON.stringify(await initialData(), null, 2));
  }
}

export async function readRuntimeData(): Promise<RuntimeData> {
  await ensureDataFile();
  return normalizeRuntimeData(JSON.parse(await readFile(/*turbopackIgnore: true*/ dataPath().file, "utf8")) as RuntimeData);
}

async function writeRuntimeData(data: RuntimeData) {
  const paths = dataPath();
  await mkdir(paths.dir, { recursive: true });
  await writeFile(/*turbopackIgnore: true*/ paths.file, JSON.stringify(data, null, 2));
}

export async function mutateRuntimeData<T>(mutator: (data: RuntimeData) => T | Promise<T>) {
  const next = queue.then(async () => {
    const data = await readRuntimeData();
    const result = await mutator(data);
    await writeRuntimeData(data);
    return result;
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
