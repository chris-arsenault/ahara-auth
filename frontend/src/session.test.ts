// @vitest-environment node
import { beforeEach, describe, expect, it, vi } from "vitest";
import { postForm } from "./apiCore";
import { Session } from "./session";
import {
  loadTokens,
  needsRefresh,
  savePasskeyReturn,
  savePendingSignIn,
  saveTokens,
  type TokenSet,
} from "./tokens";

vi.mock("./apiCore", async (importOriginal) => ({
  ...(await importOriginal<typeof import("./apiCore")>()),
  postForm: vi.fn(),
}));

const postFormMock = vi.mocked(postForm);
const NOW = 1_800_000_000_000;

class MemoryStorage implements Storage {
  private items = new Map<string, string>();
  get length() {
    return this.items.size;
  }
  clear() {
    this.items.clear();
  }
  getItem(key: string) {
    return this.items.get(key) ?? null;
  }
  key(index: number) {
    return [...this.items.keys()][index] ?? null;
  }
  removeItem(key: string) {
    this.items.delete(key);
  }
  setItem(key: string, value: string) {
    this.items.set(key, value);
  }
}

function tokens(expiresInMs: number): TokenSet {
  return {
    accessToken: "access-old",
    idToken: "id-old",
    refreshToken: "refresh-1",
    expiresAt: NOW + expiresInMs,
  };
}

function setup(storage: Storage = new MemoryStorage()) {
  const navigate = vi.fn<(url: string) => void>();
  const session = new Session({
    config: {
      apiBaseUrl: "https://api.account.ahara.io",
      cognitoDomain: "https://auth.services.ahara.io",
      cognitoClientId: "client123",
      cognitoRegion: "us-east-1",
      appBaseUrl: "https://account.ahara.io",
    },
    storage,
    navigate,
    now: () => NOW,
    fetchImpl: vi.fn(),
  });
  return { storage, navigate, session };
}

beforeEach(() => {
  postFormMock.mockReset();
});

describe("refresh decision", () => {
  it("refreshes within 60 s of expiry, not before", () => {
    expect(needsRefresh(tokens(60_001), NOW)).toBe(false);
    expect(needsRefresh(tokens(60_000), NOW)).toBe(true);
    expect(needsRefresh(tokens(5_000), NOW)).toBe(true);
    expect(needsRefresh(tokens(-1), NOW)).toBe(true);
  });
});

describe("Session.getAccessToken", () => {
  it("returns a fresh access token without refreshing", async () => {
    const { storage, session } = setup();
    saveTokens(storage, tokens(10 * 60_000));
    expect(await session.getAccessToken()).toBe("access-old");
    expect(postFormMock).not.toHaveBeenCalled();
  });

  it("refreshes near expiry and keeps the refresh token", async () => {
    const { storage, session } = setup();
    saveTokens(storage, tokens(30_000));
    postFormMock.mockResolvedValue({
      access_token: "access-new",
      id_token: "id-new",
      expires_in: 3600,
    });

    expect(await session.getAccessToken()).toBe("access-new");
    expect(postFormMock).toHaveBeenCalledWith(
      "https://auth.services.ahara.io/oauth2/token",
      {
        grant_type: "refresh_token",
        client_id: "client123",
        refresh_token: "refresh-1",
      },
      expect.any(Function),
    );
    expect(loadTokens(storage)).toEqual({
      accessToken: "access-new",
      idToken: "id-new",
      refreshToken: "refresh-1",
      expiresAt: NOW + 3_600_000,
    });
  });

  it("signs in again when refresh fails", async () => {
    const { storage, navigate, session } = setup();
    saveTokens(storage, tokens(30_000));
    postFormMock.mockRejectedValue(new Error("invalid_grant"));

    expect(await session.getAccessToken()).toBeNull();
    expect(loadTokens(storage)).toBeNull();
    expect(navigate).toHaveBeenCalledTimes(1);
    expect(navigate.mock.calls[0][0]).toMatch(
      /^https:\/\/auth\.services\.ahara\.io\/oauth2\/authorize\?/,
    );
  });
});

describe("Session sign-in redirect", () => {
  it("starts one sign-in and keeps its PKCE values through a later 401", async () => {
    const { storage, navigate, session } = setup();

    expect(await session.getAccessToken()).toBeNull();
    await session.handleUnauthorized();

    expect(navigate).toHaveBeenCalledTimes(1);
    const state = new URL(navigate.mock.calls[0][0]).searchParams.get("state");
    expect(storage.getItem("ahara-account.pkce-state")).toBe(state);
    expect(storage.getItem("ahara-account.pkce-verifier")).toMatch(
      /^[A-Za-z0-9_-]{43}$/,
    );
  });
});

describe("Session.completeSignIn", () => {
  it("signs in, then registers a passkey with only the documented parameters", async () => {
    const { storage, navigate, session } = setup();
    await session.addPasskey();
    const signIn = new URL(navigate.mock.calls[0][0]);
    expect(signIn.origin + signIn.pathname).toBe(
      "https://auth.services.ahara.io/oauth2/authorize",
    );

    postFormMock.mockResolvedValue({
      access_token: "a",
      id_token: "i",
      expires_in: 3600,
    });
    await expect(
      session.completeSignIn(
        `?code=abc&state=${signIn.searchParams.get("state")}`,
      ),
    ).resolves.toBe("add-passkey");
    expect(loadTokens(storage)?.accessToken).toBe("a");
    expect(navigate).toHaveBeenCalledTimes(2);
    expect(navigate.mock.calls[1][0]).toBe(
      "https://auth.services.ahara.io/passkeys/add?client_id=client123&redirect_uri=https%3A%2F%2Faccount.ahara.io%2Fcallback",
    );
  });

  it("treats the return from passkey registration as a check, not a code exchange", async () => {
    const storage = new MemoryStorage();
    savePasskeyReturn(storage);
    // The redirect back is a fresh page load with a new Session.
    const { session } = setup(storage);

    await expect(session.completeSignIn("?result=success")).resolves.toBe(
      "passkey-return",
    );
    expect(postFormMock).not.toHaveBeenCalled();
    expect(storage.getItem("ahara-account.pkce-flow")).toBeNull();
  });

  it("rejects a callback whose state does not match", async () => {
    const { storage, session } = setup();
    savePendingSignIn(storage, { verifier: "v", state: "expected" });
    await expect(
      session.completeSignIn("?code=abc&state=other"),
    ).rejects.toThrow(/state/);
    expect(postFormMock).not.toHaveBeenCalled();
  });

  it("redeems the code with the stored verifier", async () => {
    const { storage, session } = setup();
    savePendingSignIn(storage, { verifier: "verifier-1", state: "s1" });
    postFormMock.mockResolvedValue({
      access_token: "a",
      id_token: "i",
      refresh_token: "r",
      expires_in: 3600,
    });

    await expect(session.completeSignIn("?code=abc&state=s1")).resolves.toBe(
      "sign-in",
    );
    await session.completeSignIn("?code=abc&state=s1");

    expect(postFormMock).toHaveBeenCalledTimes(1);
    expect(postFormMock).toHaveBeenCalledWith(
      "https://auth.services.ahara.io/oauth2/token",
      {
        grant_type: "authorization_code",
        client_id: "client123",
        code: "abc",
        redirect_uri: "https://account.ahara.io/callback",
        code_verifier: "verifier-1",
      },
      expect.any(Function),
    );
    expect(loadTokens(storage)?.refreshToken).toBe("r");
  });
});
