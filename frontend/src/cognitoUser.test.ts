import { describe, expect, it, vi } from "vitest";
import { CognitoUserClient } from "./cognitoUser";
import type { FetchLike } from "./apiCore";

function setup(responses: object[]) {
  const fetchImpl = vi.fn<FetchLike>();
  for (const response of responses) {
    fetchImpl.mockResolvedValueOnce(Response.json(response));
  }
  const cognito = new CognitoUserClient({
    region: "us-east-1",
    getAccessToken: async () => "account-access-token",
    fetchImpl,
  });
  return { cognito, fetchImpl };
}

describe("Cognito passkey setup", () => {
  it("enables passkey MFA alongside existing authenticator MFA", async () => {
    const { cognito, fetchImpl } = setup([
      { Credentials: [{}] },
      {
        UserMFASettingList: ["SOFTWARE_TOKEN_MFA"],
        PreferredMfaSetting: "SOFTWARE_TOKEN_MFA",
      },
      {},
    ]);

    await expect(cognito.finishPasskeySetup()).resolves.toBe(true);

    expect(fetchImpl).toHaveBeenNthCalledWith(
      3,
      "https://cognito-idp.us-east-1.amazonaws.com/",
      expect.objectContaining({
        headers: expect.objectContaining({
          "X-Amz-Target":
            "AWSCognitoIdentityProviderService.SetUserMFAPreference",
        }),
        body: JSON.stringify({
          AccessToken: "account-access-token",
          SoftwareTokenMfaSettings: { Enabled: true, PreferredMfa: true },
          WebAuthnMfaSettings: { Enabled: true },
        }),
      }),
    );
  });

  it("keeps passkey sign-in available for an account without MFA", async () => {
    const { cognito, fetchImpl } = setup([{ Credentials: [{}] }, {}]);
    await expect(cognito.finishPasskeySetup()).resolves.toBe(true);
    expect(fetchImpl).toHaveBeenCalledTimes(2);
  });

  it("leaves MFA preferences alone when enrollment saved no credential", async () => {
    const { cognito, fetchImpl } = setup([{ Credentials: [] }]);
    await expect(cognito.finishPasskeySetup()).resolves.toBe(false);
    expect(fetchImpl).toHaveBeenCalledTimes(1);
  });

  it("lists and deletes registered passkeys", async () => {
    const { cognito, fetchImpl } = setup([
      {
        Credentials: [
          {
            CredentialId: "cred-abc",
            FriendlyCredentialName: "1Password",
            CreatedAt: 1700000000,
          },
        ],
      },
      {},
    ]);
    await expect(cognito.listPasskeys()).resolves.toEqual([
      {
        credentialId: "cred-abc",
        friendlyName: "1Password",
        createdAt: 1700000000,
      },
    ]);
    await cognito.deletePasskey("cred-abc");
    expect(fetchImpl).toHaveBeenNthCalledWith(
      2,
      "https://cognito-idp.us-east-1.amazonaws.com/",
      expect.objectContaining({
        headers: expect.objectContaining({
          "X-Amz-Target":
            "AWSCognitoIdentityProviderService.DeleteWebAuthnCredential",
        }),
        body: JSON.stringify({
          AccessToken: "account-access-token",
          CredentialId: "cred-abc",
        }),
      }),
    );
  });
});

describe("signed-in email enrollment", () => {
  it("uses only authenticated attribute operations and reads verification from Cognito", async () => {
    const address = "dana@example.org";
    const email = { Name: "email", Value: address };
    const { cognito, fetchImpl } = setup([
      { UserAttributes: [{ Name: "sub", Value: "user-id" }] },
      {},
      { UserAttributes: [email, { Name: "email_verified", Value: "false" }] },
      {},
      {},
      { UserAttributes: [email, { Name: "email_verified", Value: "true" }] },
    ]);
    expect(await cognito.getEmail()).toEqual({ address: "", verified: false });
    await cognito.addEmail(address);
    expect(await cognito.getEmail()).toEqual({ address, verified: false });
    await cognito.resendEmailCode();
    await cognito.verifyEmail("012345");
    expect(await cognito.getEmail()).toEqual({ address, verified: true });
    const requests = fetchImpl.mock.calls.map(([url, init]) => {
      expect(url).toBe("https://cognito-idp.us-east-1.amazonaws.com/");
      const target = new Headers(init?.headers).get("X-Amz-Target");
      return [target?.split(".").pop(), JSON.parse(String(init?.body))];
    });
    const auth = { AccessToken: "account-access-token" };
    expect(requests).toEqual([
      ["GetUser", auth],
      ["UpdateUserAttributes", { ...auth, UserAttributes: [email] }],
      ["GetUser", auth],
      ["GetUserAttributeVerificationCode", { ...auth, AttributeName: "email" }],
      [
        "VerifyUserAttribute",
        { ...auth, AttributeName: "email", Code: "012345" },
      ],
      ["GetUser", auth],
    ]);
  });

  it("does not submit an address without a signed-in session", async () => {
    const fetchImpl = vi.fn<FetchLike>();
    const cognito = new CognitoUserClient({
      region: "us-east-1",
      getAccessToken: async () => null,
      fetchImpl,
    });
    await expect(cognito.addEmail("dana@example.org")).rejects.toThrow(
      "Sign-in required",
    );
    expect(fetchImpl).not.toHaveBeenCalled();
  });
});
