/** Account API shapes (JSON, camelCase; times are epoch seconds). */

export type Me = {
  username: string;
  email: string | null;
  displayName: string | null;
  operator: boolean;
  mfaRequired: boolean;
  mfaEnrolled: boolean;
  federated: boolean;
};

export type AppPolicy = "open" | "self-serve" | "granted" | "hidden";

export type AppEntry = {
  key: string;
  name: string;
  url: string | null;
  policy: AppPolicy;
  granted: boolean;
  selfServe: boolean;
};

export type ApiKey = {
  id: string;
  name: string;
  apps: string[];
  scopes: string[];
  createdAt: number;
  expiresAt: number;
  revokedAt: number | null;
  lastUsedAt: number | null;
};

export type CreatedApiKey = ApiKey & {
  /** The full `ahara_<id>_<secret>` key. Returned once, never stored. */
  key: string;
};

export type CreateKeyRequest = {
  name: string;
  apps: string[];
  expiresInDays: number;
} & Partial<{
  scopes: string[];
}>;

export type AccountUser = {
  username: string;
  email: string | null;
  displayName: string | null;
  apps: Record<string, string>;
};

export type UpsertAccountUserRequest = {
  apps: Record<string, string>;
} & Partial<{
  password: string;
  email: string;
  displayName: string;
}>;
