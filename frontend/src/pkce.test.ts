// @vitest-environment node
import { createHash } from "node:crypto";
import { describe, expect, it } from "vitest";
import {
  authorizeUrl,
  base64UrlEncode,
  logoutUrl,
  pkceChallenge,
  randomUrlSafe,
  stateMatches,
} from "./pkce";

describe("PKCE challenge", () => {
  it("is base64url(SHA-256(verifier)) without padding", async () => {
    // SHA-256("abc") is the FIPS 180-2 test vector ba7816bf...15ad.
    expect(await pkceChallenge("abc")).toBe(
      "ungWv48Bz-pBQUDeXa4iI7ADYaOWF3qctBD_YfIAFa0",
    );
  });

  it("matches an independent SHA-256 for random verifiers", async () => {
    const verifier = randomUrlSafe(32);
    const expected = createHash("sha256").update(verifier).digest("base64url");
    expect(await pkceChallenge(verifier)).toBe(expected);
  });

  it("produces verifiers in the RFC 7636 alphabet and length", () => {
    const verifier = randomUrlSafe(32);
    expect(verifier).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(randomUrlSafe(32)).not.toBe(verifier);
  });

  it("encodes bytes as unpadded base64url", () => {
    expect(base64UrlEncode(new Uint8Array([251, 255, 191]))).toBe("-_-_");
    expect(base64UrlEncode(new Uint8Array([1]))).toBe("AQ");
  });
});

describe("state check", () => {
  it("accepts only an exact match of a stored state", () => {
    expect(stateMatches("abc", "abc")).toBe(true);
    expect(stateMatches("abc", "abd")).toBe(false);
    expect(stateMatches(null, "abc")).toBe(false);
    expect(stateMatches("abc", null)).toBe(false);
    expect(stateMatches("", "")).toBe(false);
  });
});

describe("managed login URLs", () => {
  it("builds the authorize URL with PKCE and the account scopes", () => {
    const url = authorizeUrl({
      cognitoDomain: "https://auth.services.ahara.io",
      clientId: "client123",
      redirectUri: "https://account.ahara.io/callback",
      codeChallenge: "challenge",
      state: "state1",
    });
    expect(url).toBe(
      "https://auth.services.ahara.io/oauth2/authorize?response_type=code&client_id=client123" +
        "&redirect_uri=https%3A%2F%2Faccount.ahara.io%2Fcallback" +
        "&scope=openid+email+profile+aws.cognito.signin.user.admin" +
        "&code_challenge=challenge&code_challenge_method=S256&state=state1",
    );
  });

  it("builds the logout URL back to the app root", () => {
    expect(
      logoutUrl(
        "https://auth.services.ahara.io",
        "client123",
        "https://account.ahara.io",
      ),
    ).toBe(
      "https://auth.services.ahara.io/logout?client_id=client123&logout_uri=https%3A%2F%2Faccount.ahara.io%2F",
    );
  });
});
