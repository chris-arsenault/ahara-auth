/** Token set handling: parsing the token endpoint response, storage, refresh timing. */
import type { HostedFlow } from "./pkce";

export const REFRESH_MARGIN_MS = 60_000;

export type TokenSet = {
  accessToken: string;
  idToken: string;
  /** Null when the token endpoint did not return one; refresh is then impossible. */
  refreshToken: string | null;
  /** Epoch milliseconds when the access token expires. */
  expiresAt: number;
};

export type TokenResponse = {
  access_token: string;
  id_token: string;
  expires_in: number;
} & Partial<{
  refresh_token: string;
  token_type: string;
}>;

/** True when the access token is expired or within 60 s of expiry. */
export function needsRefresh(tokens: TokenSet, nowMs: number): boolean {
  return tokens.expiresAt - nowMs <= REFRESH_MARGIN_MS;
}

/**
 * Builds a token set from a token endpoint response. A refresh response
 * carries no refresh token, so the previous one is kept.
 */
export function tokenSetFromResponse(
  response: TokenResponse,
  nowMs: number,
  previousRefreshToken: string | null = null,
): TokenSet {
  return {
    accessToken: response.access_token,
    idToken: response.id_token,
    refreshToken: response.refresh_token ?? previousRefreshToken,
    expiresAt: nowMs + response.expires_in * 1000,
  };
}

const TOKENS_KEY = "ahara-account.tokens";
const VERIFIER_KEY = "ahara-account.pkce-verifier";
const STATE_KEY = "ahara-account.pkce-state";
const FLOW_KEY = "ahara-account.pkce-flow";

export function loadTokens(storage: Storage): TokenSet | null {
  const raw = storage.getItem(TOKENS_KEY);
  if (!raw) {
    return null;
  }
  try {
    const parsed = JSON.parse(raw) as TokenSet;
    return typeof parsed.accessToken === "string" ? parsed : null;
  } catch {
    return null;
  }
}

export function saveTokens(storage: Storage, tokens: TokenSet) {
  storage.setItem(TOKENS_KEY, JSON.stringify(tokens));
}

/** Drops the tokens but keeps any pending sign-in (verifier and state). */
export function clearTokens(storage: Storage) {
  storage.removeItem(TOKENS_KEY);
}

export type PendingSignIn = { verifier: string; state: string };

export function savePendingSignIn(
  storage: Storage,
  pending: PendingSignIn,
  flow: HostedFlow = "sign-in",
) {
  storage.setItem(VERIFIER_KEY, pending.verifier);
  storage.setItem(STATE_KEY, pending.state);
  storage.setItem(FLOW_KEY, flow);
}

/** Records the return from /passkeys/add, which has no PKCE values. */
export function savePasskeyReturn(storage: Storage) {
  storage.removeItem(VERIFIER_KEY);
  storage.removeItem(STATE_KEY);
  storage.setItem(FLOW_KEY, "passkey-return");
}

export function takePendingSignIn(storage: Storage): {
  verifier: string | null;
  state: string | null;
  flow: HostedFlow;
} {
  const flow = storage.getItem(FLOW_KEY);
  const pending = {
    verifier: storage.getItem(VERIFIER_KEY),
    state: storage.getItem(STATE_KEY),
  };
  storage.removeItem(VERIFIER_KEY);
  storage.removeItem(STATE_KEY);
  storage.removeItem(FLOW_KEY);
  return {
    ...pending,
    flow: flow === "add-passkey" || flow === "passkey-return" ? flow : "sign-in",
  };
}
