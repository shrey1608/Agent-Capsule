import { NextResponse } from "next/server";

type Bucket = {
  count: number;
  resetAt: number;
};

type RateLimitConfig = {
  limit: number;
  windowMs: number;
};

const buckets = new Map<string, Bucket>();

function nowMs() {
  return Date.now();
}

export function clientIp(request: Request) {
  const forwardedFor = request.headers.get("x-forwarded-for")?.split(",")[0]?.trim();
  return forwardedFor || request.headers.get("x-real-ip")?.trim() || "unknown";
}

export function rateLimitKey(request: Request, scope: string, principal?: string) {
  return `${scope}:${principal || clientIp(request)}`;
}

export function checkRateLimit(key: string, config: RateLimitConfig) {
  const current = nowMs();
  const existing = buckets.get(key);
  const bucket = existing && existing.resetAt > current
    ? existing
    : { count: 0, resetAt: current + config.windowMs };
  bucket.count += 1;
  buckets.set(key, bucket);

  const remaining = Math.max(config.limit - bucket.count, 0);
  const retryAfterSeconds = Math.max(Math.ceil((bucket.resetAt - current) / 1000), 1);
  return {
    allowed: bucket.count <= config.limit,
    limit: config.limit,
    remaining,
    resetAt: bucket.resetAt,
    retryAfterSeconds
  };
}

export function rateLimitExceededResponse(result: ReturnType<typeof checkRateLimit>) {
  return NextResponse.json(
    { error: "Rate limit exceeded. Try again later." },
    {
      status: 429,
      headers: {
        "retry-after": String(result.retryAfterSeconds),
        "x-ratelimit-limit": String(result.limit),
        "x-ratelimit-remaining": String(result.remaining),
        "x-ratelimit-reset": String(Math.ceil(result.resetAt / 1000))
      }
    }
  );
}
