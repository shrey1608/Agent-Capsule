import {
  createHash,
  createHmac,
  generateKeyPairSync,
  pbkdf2Sync,
  randomBytes,
  randomUUID,
  sign,
  timingSafeEqual,
  verify
} from "node:crypto";

export function id(prefix: string) {
  return `${prefix}_${randomUUID().replace(/-/g, "").slice(0, 18)}`;
}

export function randomToken(bytes = 24) {
  return randomBytes(bytes).toString("base64url");
}

export function sha256(value: string | Buffer) {
  return createHash("sha256").update(value).digest("hex");
}

export function canonicalJson(value: unknown): string {
  if (value === null || typeof value !== "object") return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(",")}]`;
  return `{${Object.entries(value as Record<string, unknown>)
    .filter(([, entryValue]) => entryValue !== undefined)
    .sort(([a], [b]) => a.localeCompare(b))
    .map(([key, entryValue]) => `${JSON.stringify(key)}:${canonicalJson(entryValue)}`)
    .join(",")}}`;
}

function b64url(input: string | Buffer) {
  return Buffer.from(input).toString("base64").replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

function fromB64url(input: string) {
  const normalized = input.replace(/-/g, "+").replace(/_/g, "/");
  return Buffer.from(`${normalized}${"=".repeat((4 - (normalized.length % 4)) % 4)}`, "base64");
}

function jwtSecret() {
  if (process.env.TRACERYX_JWT_SECRET) return process.env.TRACERYX_JWT_SECRET;
  if (process.env.NODE_ENV === "production") {
    throw new Error("TRACERYX_JWT_SECRET is required in production.");
  }
  return "local-traceryx-console-secret";
}

export function signJwt(payload: Record<string, unknown>, expiresInSeconds = 60 * 60 * 8) {
  const now = Math.floor(Date.now() / 1000);
  const header = b64url(JSON.stringify({ alg: "HS256", typ: "JWT" }));
  const body = b64url(JSON.stringify({ ...payload, iat: now, exp: now + expiresInSeconds }));
  const signature = createHmac("sha256", jwtSecret()).update(`${header}.${body}`).digest();
  return `${header}.${body}.${b64url(signature)}`;
}

export function verifyJwt<T extends Record<string, unknown>>(token: string): T | null {
  const [header, body, signature] = token.split(".");
  if (!header || !body || !signature) return null;
  const expected = createHmac("sha256", jwtSecret()).update(`${header}.${body}`).digest();
  const actual = fromB64url(signature);
  if (actual.length !== expected.length || !timingSafeEqual(actual, expected)) return null;
  const payload = JSON.parse(fromB64url(body).toString("utf8")) as T & { exp?: number };
  if (typeof payload.exp === "number" && payload.exp < Math.floor(Date.now() / 1000)) return null;
  return payload;
}

export function hashPassword(password: string) {
  const salt = randomBytes(16).toString("hex");
  const derived = pbkdf2Sync(password, salt, 210_000, 32, "sha256").toString("hex");
  return `pbkdf2_sha256$210000$${salt}$${derived}`;
}

export function verifyPassword(password: string, stored: string) {
  const [algorithm, iterations, salt, hash] = stored.split("$");
  if (algorithm !== "pbkdf2_sha256" || !iterations || !salt || !hash) return false;
  const derived = pbkdf2Sync(password, salt, Number(iterations), 32, "sha256");
  const actual = Buffer.from(hash, "hex");
  return actual.length === derived.length && timingSafeEqual(actual, derived);
}

export function generateEd25519KeyPair() {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  return {
    publicKeyPem: publicKey.export({ format: "pem", type: "spki" }).toString(),
    privateKeyPem: privateKey.export({ format: "pem", type: "pkcs8" }).toString()
  };
}

export function signEd25519(privateKeyPem: string, body: unknown) {
  const canonical = canonicalJson(body);
  return {
    canonicalHash: sha256(canonical),
    signature: sign(null, Buffer.from(canonical), privateKeyPem).toString("base64")
  };
}

export function verifyEd25519(publicKeyPem: string, body: unknown, signatureBase64: string) {
  return verify(null, Buffer.from(canonicalJson(body)), publicKeyPem, Buffer.from(signatureBase64, "base64"));
}
