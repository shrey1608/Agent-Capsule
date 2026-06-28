"use client";

const STORAGE_KEY = "agent-capsule-console-session-token";
const SERVER_RENDER_TOKEN = "server-render-token-unavailable";

export function getEphemeralSessionToken() {
  if (typeof window === "undefined") {
    return SERVER_RENDER_TOKEN;
  }

  const existing = window.sessionStorage.getItem(STORAGE_KEY);
  if (existing) {
    return existing;
  }

  const bytes = new Uint8Array(24);
  window.crypto.getRandomValues(bytes);
  const token = Array.from(bytes)
    .map((byte) => byte.toString(16).padStart(2, "0"))
    .join("");
  window.sessionStorage.setItem(STORAGE_KEY, token);
  return token;
}

export function getStoredSessionToken() {
  if (typeof window === "undefined") {
    return null;
  }

  return window.sessionStorage.getItem(STORAGE_KEY);
}

export function rotateEphemeralSessionToken() {
  if (typeof window === "undefined") {
    return SERVER_RENDER_TOKEN;
  }

  window.sessionStorage.removeItem(STORAGE_KEY);
  return getEphemeralSessionToken();
}

export function setEphemeralSessionToken(token: string) {
  if (typeof window === "undefined") {
    return SERVER_RENDER_TOKEN;
  }

  window.sessionStorage.setItem(STORAGE_KEY, token);
  return token;
}
