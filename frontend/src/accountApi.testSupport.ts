import { vi } from "vitest";
import type { AccountApi, ApiEvent } from "./accountApi";
import type { CognitoUserApi } from "./cognitoUser";
import type { AppEntry, Me } from "./types";

export const regularMe: Me = {
  username: "04482438-6011-709d-dana",
  email: "dana@example.org",
  displayName: "Dana",
  operator: false,
  mfaRequired: false,
  mfaEnrolled: false,
  federated: false,
};

export const sampleApps: AppEntry[] = [
  {
    key: "svap",
    name: "SVAP",
    url: "https://svap.ahara.io",
    policy: "granted",
    granted: true,
    selfServe: false,
  },
  {
    key: "canonry",
    name: "Canonry",
    url: "https://canonry.ahara.io",
    policy: "self-serve",
    granted: false,
    selfServe: true,
  },
  {
    key: "notes",
    name: "Notes",
    url: null,
    policy: "open",
    granted: true,
    selfServe: false,
  },
];

export type FakeAccountApi = AccountApi & {
  emit: (event: ApiEvent) => void;
};

/** A complete fake of the account API module; override what a test needs. */
export function fakeAccountApi(
  overrides: Partial<AccountApi> = {},
): FakeAccountApi {
  const listeners = new Set<(event: ApiEvent) => void>();
  return {
    getMe: vi.fn(async () => regularMe),
    listApps: vi.fn(async () => sampleApps),
    addApp: vi.fn(async () => undefined),
    removeApp: vi.fn(async () => undefined),
    listKeys: vi.fn(async () => []),
    createKey: vi.fn(async () => {
      throw new Error("createKey not stubbed");
    }),
    revokeKey: vi.fn(async () => undefined),
    listAppCatalog: vi.fn(async () => sampleApps),
    listUsers: vi.fn(async () => []),
    upsertUser: vi.fn(async (username) => ({
      username,
      email: null,
      displayName: null,
      apps: {},
    })),
    deleteUser: vi.fn(async () => undefined),
    subscribe: (listener) => {
      listeners.add(listener);
      return () => {
        listeners.delete(listener);
      };
    },
    emit: (event) => listeners.forEach((listener) => listener(event)),
    ...overrides,
  };
}

export function fakeCognitoUser(
  overrides: Partial<CognitoUserApi> = {},
): CognitoUserApi {
  return {
    getEmail: vi.fn(async () => ({
      address: "dana@example.org",
      verified: true,
    })),
    addEmail: vi.fn(async () => undefined),
    resendEmailCode: vi.fn(async () => undefined),
    verifyEmail: vi.fn(async () => undefined),
    associateSoftwareToken: vi.fn(async () => "JBSWY3DPEHPK3PXP"),
    verifySoftwareToken: vi.fn(async () => undefined),
    preferSoftwareToken: vi.fn(async () => undefined),
    finishPasskeySetup: vi.fn(async () => true),
    listPasskeys: vi.fn(async () => []),
    deletePasskey: vi.fn(async () => undefined),
    ...overrides,
  };
}
