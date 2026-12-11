import type { ApiKey, AppEntry, CreateKeyRequest } from "./types";

export type KeyStatus = "active" | "expired" | "revoked";

/** Revocation wins over expiry; a key is expired from its expiresAt second on. */
export function deriveKeyStatus(key: ApiKey, nowSeconds: number): KeyStatus {
  if (key.revokedAt !== null) {
    return "revoked";
  }
  return key.expiresAt <= nowSeconds ? "expired" : "active";
}

export function nowSeconds() {
  return Math.floor(Date.now() / 1000);
}

export function formatEpoch(seconds: number): string {
  return new Date(seconds * 1000).toLocaleString(undefined, {
    dateStyle: "medium",
    timeStyle: "short",
  });
}

export function formatLastUsed(key: ApiKey): string {
  return key.lastUsedAt === null
    ? "Never used"
    : `Last used ${formatEpoch(key.lastUsedAt)}`;
}

export const EXPIRY_CHOICES = [7, 30, 90, 365] as const;
export const DEFAULT_EXPIRY_DAYS = 90;
export const KEY_NAME_MAX = 64;

/** Apps a key can target: granted to the account and reachable at a URL. */
export function keyEligibleApps(apps: AppEntry[]): AppEntry[] {
  return apps.filter((app) => app.granted && app.url !== null);
}

export function parseScopes(text: string): string[] {
  return text
    .split(",")
    .map((scope) => scope.trim())
    .filter((scope) => scope.length > 0);
}

export type KeyDraft = {
  name: string;
  apps: string[];
  expiresInDays: number;
  scopes: string;
};

export function blankKeyDraft(): KeyDraft {
  return { name: "", apps: [], expiresInDays: DEFAULT_EXPIRY_DAYS, scopes: "" };
}

/** Returns a problem to show, or null when the draft can be sent. */
export function keyDraftProblem(draft: KeyDraft): string | null {
  const length = draft.name.trim().length;
  if (length < 1 || length > KEY_NAME_MAX) {
    return `Name must be 1 to ${KEY_NAME_MAX} characters.`;
  }
  if (draft.apps.length === 0) {
    return "Choose at least one app.";
  }
  return null;
}

/** Builds the POST /keys body; scopes are omitted when none were entered. */
export function keyRequestFromDraft(draft: KeyDraft): CreateKeyRequest {
  const scopes = parseScopes(draft.scopes);
  const request: CreateKeyRequest = {
    name: draft.name.trim(),
    apps: draft.apps,
    expiresInDays: draft.expiresInDays,
  };
  return scopes.length > 0 ? { ...request, scopes } : request;
}
