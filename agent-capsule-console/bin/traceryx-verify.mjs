#!/usr/bin/env node
import { createHash, verify } from "node:crypto";
import { readFileSync } from "node:fs";

function usage() {
  console.error("Usage: node bin/traceryx-verify.mjs <packet.json> --public-key <public-key.pem> [--previous <packet.json>] [--json]");
}

function canonicalJson(value) {
  if (value === null || typeof value !== "object") return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(",")}]`;
  return `{${Object.entries(value)
    .filter(([, entryValue]) => entryValue !== undefined)
    .sort(([a], [b]) => a.localeCompare(b))
    .map(([key, entryValue]) => `${JSON.stringify(key)}:${canonicalJson(entryValue)}`)
    .join(",")}}`;
}

function sha256(value) {
  return createHash("sha256").update(value).digest("hex");
}

function readJson(path) {
  return JSON.parse(readFileSync(path, "utf8"));
}

function argValue(args, flag) {
  const index = args.indexOf(flag);
  if (index === -1) return null;
  return args[index + 1] ?? null;
}

const args = process.argv.slice(2);
const packetPath = args.find((arg) => !arg.startsWith("--") && arg !== argValue(args, "--public-key") && arg !== argValue(args, "--previous"));
const publicKeyPath = argValue(args, "--public-key");
const previousPath = argValue(args, "--previous");
const asJson = args.includes("--json");

if (!packetPath || !publicKeyPath) {
  usage();
  process.exit(2);
}

const packet = readJson(packetPath);
const previous = previousPath ? readJson(previousPath) : null;
const publicKeyPem = readFileSync(publicKeyPath, "utf8");
const body = packet.packet ?? packet;
const canonical = canonicalJson(body);
const computedCanonicalHash = sha256(canonical);
const expectedPreviousHash = packet.prevPacketHash ?? body.chain?.prevPacketHash ?? null;
const previousHash = previous?.canonicalHash ?? null;
const chainEnvelopeValid = (body.chain?.prevPacketHash ?? null) === (packet.prevPacketHash ?? null);
const chainLinkValid = expectedPreviousHash === null || previousHash === expectedPreviousHash;
const signatureValid = verify(null, Buffer.from(canonical), publicKeyPem, Buffer.from(packet.signature, "base64"));
const traceCompatible = body.traceClaim?.schema === "trace.trust_record.v0" && Boolean(body.traceClaim?.eat_profile);
const result = {
  packetId: packet.id,
  runId: packet.runId,
  canonicalHash: packet.canonicalHash,
  computedCanonicalHash,
  prevPacketHash: expectedPreviousHash,
  keyId: packet.keyId,
  signatureAlgorithm: packet.signatureAlgorithm,
  canonicalValid: computedCanonicalHash === packet.canonicalHash,
  signatureValid,
  chainEnvelopeValid,
  chainLinkValid,
  traceCompatible,
  verified: computedCanonicalHash === packet.canonicalHash && signatureValid && chainEnvelopeValid && chainLinkValid
};

if (asJson) {
  console.log(JSON.stringify(result, null, 2));
} else {
  console.log(`packet: ${result.packetId}`);
  console.log(`canonical hash: ${result.canonicalValid ? "valid" : "invalid"}`);
  console.log(`signature: ${result.signatureValid ? "valid" : "invalid"}`);
  console.log(`chain envelope: ${result.chainEnvelopeValid ? "valid" : "invalid"}`);
  console.log(`chain link: ${result.chainLinkValid ? "valid" : "missing previous packet"}`);
  console.log(`TRACE projection: ${result.traceCompatible ? "present" : "missing"}`);
  console.log(`verified: ${result.verified ? "yes" : "no"}`);
}

process.exit(result.verified ? 0 : 1);
