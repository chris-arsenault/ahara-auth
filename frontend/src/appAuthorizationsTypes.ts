import type { AccountApi } from "./accountApi";
import type { AccountUser, AppEntry, UpsertAccountUserRequest } from "./types";

export type AppAuthorizationsApi = Pick<
  AccountApi,
  "listUsers" | "upsertUser" | "deleteUser" | "listApps"
>;

/** The break-glass account: always admitted, never deleted from here. */
export const BREAK_GLASS_USERNAME = "chris";

export const ROLES = ["admin", "readonly", "member"];
export const DEFAULT_ROLE = "admin";

export type CatalogApp = { key: string; label: string };

export type Draft = {
  username: string;
  email: string;
  displayName: string;
  password: string;
  apps: Record<string, string>;
  isNew: boolean;
};

/**
 * Apps the operator can grant: the registry apps the account API lists,
 * plus any app key already present in someone's grants.
 */
export function buildCatalog(
  apps: AppEntry[],
  users: AccountUser[],
): CatalogApp[] {
  const catalog = new Map<string, string>();
  apps.forEach((app) => catalog.set(app.key, app.name));
  users.forEach((user) =>
    Object.keys(user.apps).forEach((key) => {
      if (!catalog.has(key)) {
        catalog.set(key, key);
      }
    }),
  );
  return [...catalog.entries()]
    .map(([key, label]) => ({ key, label }))
    .sort((a, b) => a.label.localeCompare(b.label));
}

export function blankDraft(): Draft {
  return {
    username: "",
    email: "",
    displayName: "",
    password: "",
    apps: {},
    isNew: true,
  };
}

export function draftFromUser(user: AccountUser): Draft {
  return {
    username: user.username,
    email: user.email ?? "",
    displayName: user.displayName ?? "",
    password: "",
    apps: { ...user.apps },
    isNew: false,
  };
}

/** Empty optional fields are omitted from the request. */
export function upsertRequestFromDraft(draft: Draft): UpsertAccountUserRequest {
  const request: UpsertAccountUserRequest = { apps: draft.apps };
  const email = draft.email.trim();
  const displayName = draft.displayName.trim();
  if (email) {
    request.email = email;
  }
  if (displayName) {
    request.displayName = displayName;
  }
  if (draft.isNew && draft.password) {
    request.password = draft.password;
  }
  return request;
}

export function appSummary(user: AccountUser): string {
  if (user.username === BREAK_GLASS_USERNAME) {
    return "global override";
  }
  return (
    Object.entries(user.apps)
      .map(([key, role]) => `${key}:${role}`)
      .join(", ") || "none"
  );
}
