import {
  ApiClientError,
  authenticatedRequest,
  isMfaRequiredError,
  type AccessTokenRequest,
  type ApiRequestOptions,
  type FetchLike,
} from "./apiCore";
import type {
  AccountUser,
  ApiKey,
  AppEntry,
  CreateKeyRequest,
  CreatedApiKey,
  Me,
  UpsertAccountUserRequest,
} from "./types";

export type ApiEvent = "mfa_required" | "unauthorized";

/** True when the account must use MFA and has not set it up yet. */
export function mfaSetupRequired(me: Me): boolean {
  return me.mfaRequired && !me.mfaEnrolled;
}

export type AccountApi = {
  getMe: () => Promise<Me>;
  listApps: () => Promise<AppEntry[]>;
  addApp: (key: string) => Promise<void>;
  removeApp: (key: string) => Promise<void>;
  listKeys: () => Promise<ApiKey[]>;
  createKey: (request: CreateKeyRequest) => Promise<CreatedApiKey>;
  revokeKey: (id: string) => Promise<void>;
  /** Every registry app, for the operator granting access. */
  listAppCatalog: () => Promise<AppEntry[]>;
  listUsers: () => Promise<AccountUser[]>;
  upsertUser: (
    username: string,
    request: UpsertAccountUserRequest,
  ) => Promise<AccountUser>;
  deleteUser: (username: string) => Promise<void>;
  /** Notified when any call answers 403 mfa_required or a final 401. */
  subscribe: (listener: (event: ApiEvent) => void) => () => void;
};

export type AccountApiDeps = {
  baseUrl: string;
  getAccessToken: (request?: AccessTokenRequest) => Promise<string | null>;
  /** Called after a final 401; expected to start sign-in again. */
  onUnauthorized: () => unknown;
  fetchImpl: FetchLike;
};

const segment = encodeURIComponent;

export class AccountApiClient implements AccountApi {
  private readonly deps: AccountApiDeps;
  private readonly listeners = new Set<(event: ApiEvent) => void>();

  constructor(deps: AccountApiDeps) {
    this.deps = deps;
  }

  getMe = () => this.request<Me>("/me");
  listApps = () => this.request<AppEntry[]>("/apps");
  addApp = (key: string) =>
    this.request<void>(`/apps/${segment(key)}`, { method: "PUT" });
  removeApp = (key: string) =>
    this.request<void>(`/apps/${segment(key)}`, { method: "DELETE" });
  listKeys = () => this.request<ApiKey[]>("/keys");
  createKey = (request: CreateKeyRequest) =>
    this.request<CreatedApiKey>("/keys", { method: "POST", body: request });
  revokeKey = (id: string) =>
    this.request<void>(`/keys/${segment(id)}`, { method: "DELETE" });
  listAppCatalog = () => this.request<AppEntry[]>("/admin/apps");
  listUsers = () => this.request<AccountUser[]>("/admin/users");
  upsertUser = (username: string, request: UpsertAccountUserRequest) =>
    this.request<AccountUser>(`/admin/users/${segment(username)}`, {
      method: "PUT",
      body: request,
    });
  deleteUser = (username: string) =>
    this.request<void>(`/admin/users/${segment(username)}`, {
      method: "DELETE",
    });

  subscribe = (listener: (event: ApiEvent) => void) => {
    this.listeners.add(listener);
    return () => {
      this.listeners.delete(listener);
    };
  };

  private async request<T>(
    path: string,
    requestOptions: ApiRequestOptions = {},
  ): Promise<T> {
    try {
      return await authenticatedRequest<T>({
        url: `${this.deps.baseUrl}${path}`,
        getAccessToken: this.deps.getAccessToken,
        requestOptions,
        fetchImpl: this.deps.fetchImpl,
      });
    } catch (error) {
      this.notify(error);
      throw error;
    }
  }

  private notify(error: unknown) {
    if (isMfaRequiredError(error)) {
      this.listeners.forEach((listener) => listener("mfa_required"));
    } else if (error instanceof ApiClientError && error.status === 401) {
      this.deps.onUnauthorized();
      this.listeners.forEach((listener) => listener("unauthorized"));
    }
  }
}
