/**
 * Managed-login session: authorization code + PKCE against the Cognito
 * domain, tokens in localStorage so the session survives closing the tab,
 * refresh shortly before expiry.
 */
import { defaultFetch, postForm, type FetchLike } from "./apiCore";
import type { AppConfig } from "./config";
import {
  authorizeUrl,
  logoutUrl,
  passkeyAddUrl,
  pkceChallenge,
  randomUrlSafe,
  stateMatches,
  type HostedFlow,
} from "./pkce";
import {
  clearTokens,
  loadTokens,
  needsRefresh,
  savePasskeyReturn,
  savePendingSignIn,
  saveTokens,
  takePendingSignIn,
  tokenSetFromResponse,
  type TokenResponse,
  type TokenSet,
} from "./tokens";

export type SessionDeps = {
  config: AppConfig;
  storage: Storage;
  navigate: (url: string) => void;
  now: () => number;
  fetchImpl: FetchLike;
};

export class Session {
  private readonly deps: SessionDeps;
  private refreshing: Promise<TokenSet | null> | null = null;
  private redirecting = false;
  private completing: Promise<HostedFlow> | null = null;

  constructor(deps: SessionDeps) {
    this.deps = deps;
  }

  get redirectUri() {
    return `${this.deps.config.appBaseUrl}/callback`;
  }

  hasTokens(): boolean {
    return loadTokens(this.deps.storage) !== null;
  }

  /** Starts managed login once; the browser leaves the app. */
  signIn(): Promise<void> {
    return this.startHostedFlow("sign-in");
  }

  /**
   * Signs in through managed login first, so /passkeys/add has a live Cognito
   * session; completeSignIn then continues to passkey registration.
   */
  addPasskey(): Promise<void> {
    return this.startHostedFlow("add-passkey");
  }

  private async startHostedFlow(flow: HostedFlow): Promise<void> {
    if (this.redirecting) {
      return;
    }
    this.redirecting = true;
    try {
      const verifier = randomUrlSafe(32);
      const state = randomUrlSafe(16);
      const codeChallenge = await pkceChallenge(verifier);
      savePendingSignIn(this.deps.storage, { verifier, state }, flow);
      this.deps.navigate(
        authorizeUrl({
          cognitoDomain: this.deps.config.cognitoDomain,
          clientId: this.deps.config.cognitoClientId,
          redirectUri: this.redirectUri,
          codeChallenge,
          state,
        }),
      );
    } catch (error) {
      this.redirecting = false;
      throw error;
    }
  }

  /**
   * Handles the /callback query string: checks state, redeems the code.
   * Repeated calls share one exchange, since the code and the stored PKCE
   * values can be used only once. After the sign-in that starts passkey
   * registration it leaves for /passkeys/add; the return from there carries
   * no code, and the caller checks the account for the new passkey.
   */
  completeSignIn(search: string): Promise<HostedFlow> {
    this.completing ??= this.exchangeCode(search);
    return this.completing;
  }

  private async exchangeCode(search: string): Promise<HostedFlow> {
    const params = new URLSearchParams(search);
    const pending = takePendingSignIn(this.deps.storage);
    const failure = params.get("error");
    if (failure) {
      throw new Error(params.get("error_description") ?? failure);
    }
    if (pending.flow === "passkey-return") {
      return pending.flow;
    }
    const code = params.get("code");
    if (!stateMatches(pending.state, params.get("state"))) {
      throw new Error("Sign-in state did not match. Please sign in again.");
    }
    if (!code || !pending.verifier) {
      throw new Error("Sign-in response was incomplete. Please sign in again.");
    }
    const response = await postForm<TokenResponse>(
      this.tokenEndpoint(),
      {
        grant_type: "authorization_code",
        client_id: this.deps.config.cognitoClientId,
        code,
        redirect_uri: this.redirectUri,
        code_verifier: pending.verifier,
      },
      this.deps.fetchImpl,
    );
    saveTokens(
      this.deps.storage,
      tokenSetFromResponse(response, this.deps.now()),
    );
    if (pending.flow === "add-passkey") {
      savePasskeyReturn(this.deps.storage);
      this.deps.navigate(
        passkeyAddUrl(
          this.deps.config.cognitoDomain,
          this.deps.config.cognitoClientId,
          this.redirectUri,
        ),
      );
    }
    return pending.flow;
  }

  /**
   * Returns a usable access token, refreshing it when it is within 60 s of
   * expiry (or when forced). Without tokens, or when refresh fails, starts
   * sign-in again and returns null.
   */
  async getAccessToken(
    request: Partial<{ forceRefresh: boolean }> = {},
  ): Promise<string | null> {
    const tokens = loadTokens(this.deps.storage);
    if (!tokens) {
      await this.signIn();
      return null;
    }
    if (!request.forceRefresh && !needsRefresh(tokens, this.deps.now())) {
      return tokens.accessToken;
    }
    this.refreshing ??= this.refresh(tokens).finally(() => {
      this.refreshing = null;
    });
    const refreshed = await this.refreshing;
    if (!refreshed) {
      await this.handleUnauthorized();
      return null;
    }
    return refreshed.accessToken;
  }

  /**
   * The tokens are unusable: drop them and sign in again. Only the tokens
   * are removed, so a sign-in already under way keeps its PKCE values.
   */
  async handleUnauthorized(): Promise<void> {
    clearTokens(this.deps.storage);
    await this.signIn();
  }

  /** Clears the session and signs out of the Cognito domain. */
  signOut() {
    this.deps.storage.clear();
    this.deps.navigate(
      logoutUrl(
        this.deps.config.cognitoDomain,
        this.deps.config.cognitoClientId,
        this.deps.config.appBaseUrl,
      ),
    );
  }

  private async refresh(tokens: TokenSet): Promise<TokenSet | null> {
    if (!tokens.refreshToken) {
      return null;
    }
    try {
      const response = await postForm<TokenResponse>(
        this.tokenEndpoint(),
        {
          grant_type: "refresh_token",
          client_id: this.deps.config.cognitoClientId,
          refresh_token: tokens.refreshToken,
        },
        this.deps.fetchImpl,
      );
      const next = tokenSetFromResponse(
        response,
        this.deps.now(),
        tokens.refreshToken,
      );
      saveTokens(this.deps.storage, next);
      return next;
    } catch {
      return null;
    }
  }

  private tokenEndpoint() {
    return `${this.deps.config.cognitoDomain}/oauth2/token`;
  }
}

export function browserSession(config: AppConfig): Session {
  return new Session({
    config,
    storage: window.localStorage,
    navigate: (url) => window.location.assign(url),
    now: () => Date.now(),
    fetchImpl: defaultFetch,
  });
}
