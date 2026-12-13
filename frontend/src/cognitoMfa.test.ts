import { describe, expect, it, vi } from "vitest";
import { CognitoMfaClient } from "./cognitoMfa";
import type { FetchLike } from "./apiCore";

function setup(responses: object[]) {
  const fetchImpl = vi.fn<FetchLike>();
  for (const response of responses) {
    fetchImpl.mockResolvedValueOnce(Response.json(response));
  }
  const mfa = new CognitoMfaClient({
    region: "us-east-1",
    getAccessToken: async () => "account-access-token",
    fetchImpl,
  });
  return { mfa, fetchImpl };
}

describe("Cognito passkey setup", () => {
  it("enables passkey MFA alongside existing authenticator MFA", async () => {
    const { mfa, fetchImpl } = setup([
      { Credentials: [{}] },
      {
        UserMFASettingList: ["SOFTWARE_TOKEN_MFA"],
        PreferredMfaSetting: "SOFTWARE_TOKEN_MFA",
      },
      {},
    ]);

    await expect(mfa.finishPasskeySetup()).resolves.toBe(true);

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
    const { mfa, fetchImpl } = setup([{ Credentials: [{}] }, {}]);
    await expect(mfa.finishPasskeySetup()).resolves.toBe(true);
    expect(fetchImpl).toHaveBeenCalledTimes(2);
  });

  it("leaves MFA preferences alone when enrollment saved no credential", async () => {
    const { mfa, fetchImpl } = setup([{ Credentials: [] }]);
    await expect(mfa.finishPasskeySetup()).resolves.toBe(false);
    expect(fetchImpl).toHaveBeenCalledTimes(1);
  });
});
