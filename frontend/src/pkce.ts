/** Authorization code + PKCE helpers (RFC 7636), using Web Crypto only. */

export function base64UrlEncode(bytes: Uint8Array): string {
  let binary = "";
  bytes.forEach((byte) => {
    binary += String.fromCharCode(byte);
  });
  // Base64 pads with at most two "=".
  return btoa(binary)
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/={1,2}$/, "");
}

/** A URL-safe random string with `byteLength` bytes of entropy. */
export function randomUrlSafe(byteLength = 32): string {
  const bytes = new Uint8Array(byteLength);
  crypto.getRandomValues(bytes);
  return base64UrlEncode(bytes);
}

/** code_challenge = base64url(SHA-256(code_verifier)). */
export async function pkceChallenge(verifier: string): Promise<string> {
  const digest = await crypto.subtle.digest(
    "SHA-256",
    new TextEncoder().encode(verifier),
  );
  return base64UrlEncode(new Uint8Array(digest));
}

/** The callback's state must equal the one stored before the redirect. */
export function stateMatches(
  expected: string | null,
  received: string | null,
): boolean {
  return Boolean(expected) && Boolean(received) && expected === received;
}

export type AuthorizeUrlRequest = {
  cognitoDomain: string;
  clientId: string;
  redirectUri: string;
  codeChallenge: string;
  state: string;
};

/**
 * What the pending hosted redirect is for. "add-passkey" signs in first so
 * Cognito has a fresh managed-login session; "passkey-return" is the return
 * from /passkeys/add, which carries no authorization code.
 */
export type HostedFlow = "sign-in" | "add-passkey" | "passkey-return";

export const SCOPES = [
  "openid",
  "email",
  "profile",
  "aws.cognito.signin.user.admin",
];

export function authorizeUrl({
  cognitoDomain,
  clientId,
  redirectUri,
  codeChallenge,
  state,
}: AuthorizeUrlRequest): string {
  const query = new URLSearchParams({
    response_type: "code",
    client_id: clientId,
    redirect_uri: redirectUri,
    scope: SCOPES.join(" "),
    code_challenge: codeChallenge,
    code_challenge_method: "S256",
    state,
  });
  return `${cognitoDomain}/oauth2/authorize?${query.toString()}`;
}

/** Managed-login passkey registration; needs a signed-in Cognito session. */
export function passkeyAddUrl(
  cognitoDomain: string,
  clientId: string,
  redirectUri: string,
): string {
  const query = new URLSearchParams({
    client_id: clientId,
    redirect_uri: redirectUri,
  });
  return `${cognitoDomain}/passkeys/add?${query.toString()}`;
}

export function logoutUrl(
  cognitoDomain: string,
  clientId: string,
  appBaseUrl: string,
): string {
  const query = new URLSearchParams({
    client_id: clientId,
    logout_uri: `${appBaseUrl}/`,
  });
  return `${cognitoDomain}/logout?${query.toString()}`;
}
