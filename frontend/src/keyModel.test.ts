import { describe, expect, it } from "vitest";
import {
  blankKeyDraft,
  deriveKeyStatus,
  keyDraftProblem,
  keyEligibleApps,
  keyRequestFromDraft,
  parseScopes,
} from "./keyModel";
import type { ApiKey, AppEntry } from "./types";

const NOW = 1_800_000_000;

function key(overrides: Partial<ApiKey>): ApiKey {
  return {
    id: "k1",
    name: "agent",
    apps: ["svap"],
    scopes: [],
    createdAt: NOW - 100,
    expiresAt: NOW + 100,
    revokedAt: null,
    lastUsedAt: null,
    ...overrides,
  };
}

describe("deriveKeyStatus", () => {
  it("is active before expiry and not revoked", () => {
    expect(deriveKeyStatus(key({}), NOW)).toBe("active");
  });

  it("is expired at and after expiresAt", () => {
    expect(deriveKeyStatus(key({ expiresAt: NOW }), NOW)).toBe("expired");
    expect(deriveKeyStatus(key({ expiresAt: NOW - 1 }), NOW)).toBe("expired");
  });

  it("reports revoked over expired", () => {
    expect(
      deriveKeyStatus(key({ revokedAt: NOW - 5, expiresAt: NOW - 1 }), NOW),
    ).toBe("revoked");
    expect(deriveKeyStatus(key({ revokedAt: NOW - 5 }), NOW)).toBe("revoked");
  });
});

describe("key drafts", () => {
  it("offers only granted apps that have a URL", () => {
    const apps: AppEntry[] = [
      app("a", true, "https://a"),
      app("b", false, "https://b"),
      app("c", true, null),
    ];
    expect(keyEligibleApps(apps).map((entry) => entry.key)).toEqual(["a"]);
  });

  it("validates name length and app choice", () => {
    expect(keyDraftProblem({ ...blankKeyDraft(), apps: ["a"] })).toMatch(
      /Name/,
    );
    expect(
      keyDraftProblem({
        ...blankKeyDraft(),
        name: "x".repeat(65),
        apps: ["a"],
      }),
    ).toMatch(/Name/);
    expect(keyDraftProblem({ ...blankKeyDraft(), name: "ok" })).toMatch(/app/);
    expect(
      keyDraftProblem({
        ...blankKeyDraft(),
        name: "x".repeat(64),
        apps: ["a"],
      }),
    ).toBeNull();
  });

  it("omits empty scopes and splits comma-separated ones", () => {
    expect(parseScopes(" read, ,write ")).toEqual(["read", "write"]);
    expect(
      keyRequestFromDraft({ ...blankKeyDraft(), name: " n ", apps: ["a"] }),
    ).toEqual({ name: "n", apps: ["a"], expiresInDays: 90 });
    expect(
      keyRequestFromDraft({
        name: "n",
        apps: ["a"],
        expiresInDays: 7,
        scopes: "read",
      }),
    ).toEqual({ name: "n", apps: ["a"], expiresInDays: 7, scopes: ["read"] });
  });
});

function app(key: string, granted: boolean, url: string | null): AppEntry {
  return {
    key,
    name: key,
    url,
    policy: "granted",
    granted,
    selfServe: false,
  };
}
