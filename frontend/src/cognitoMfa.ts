/**
 * MFA enrollment against the Cognito user API, authorized by the signed-in
 * user's access token (scope aws.cognito.signin.user.admin). No SDK.
 */
import { ApiClientError, postJson, type FetchLike } from "./apiCore";

export type MfaApi = {
  /** Starts enrollment and returns the TOTP secret. */
  associateSoftwareToken: () => Promise<string>;
  /** Confirms the first code from the authenticator app. */
  verifySoftwareToken: (code: string, deviceName: string) => Promise<void>;
  /** Makes TOTP the enabled, preferred MFA method. */
  preferSoftwareToken: () => Promise<void>;
  /** Confirms a passkey exists and enables its use alongside authenticator MFA. */
  finishPasskeySetup: () => Promise<boolean>;
};

export type CognitoMfaDeps = {
  region: string;
  getAccessToken: () => Promise<string | null>;
  fetchImpl: FetchLike;
};

export class CognitoMfaClient implements MfaApi {
  private readonly deps: CognitoMfaDeps;

  constructor(deps: CognitoMfaDeps) {
    this.deps = deps;
  }

  associateSoftwareToken = async () => {
    const result = await this.call<{ SecretCode: string }>(
      "AssociateSoftwareToken",
      {},
    );
    return result.SecretCode;
  };

  verifySoftwareToken = async (code: string, deviceName: string) => {
    const result = await this.call<{ Status: string }>("VerifySoftwareToken", {
      UserCode: code,
      FriendlyDeviceName: deviceName,
    });
    if (result.Status !== "SUCCESS") {
      throw new ApiClientError(400, "verify_failed", "Code was not accepted");
    }
  };

  preferSoftwareToken = async () => {
    await this.call("SetUserMFAPreference", {
      SoftwareTokenMfaSettings: { Enabled: true, PreferredMfa: true },
    });
  };

  finishPasskeySetup = async () => {
    const { Credentials = [] } = await this.call<
      Partial<{ Credentials: unknown[] }>
    >("ListWebAuthnCredentials", { MaxResults: 1 });
    if (!Credentials.length) {
      return false;
    }
    const { UserMFASettingList, PreferredMfaSetting } = await this.call<
      Partial<{ UserMFASettingList: string[]; PreferredMfaSetting: string }>
    >("GetUser", {});
    if (UserMFASettingList?.includes("SOFTWARE_TOKEN_MFA")) {
      await this.call("SetUserMFAPreference", {
        // Cognito requires another enabled method in the WebAuthn MFA request.
        SoftwareTokenMfaSettings: {
          Enabled: true,
          PreferredMfa: PreferredMfaSetting === "SOFTWARE_TOKEN_MFA",
        },
        WebAuthnMfaSettings: { Enabled: true },
      });
    }
    return true;
  };

  private async call<T>(operation: string, body: Record<string, unknown>) {
    const accessToken = await this.deps.getAccessToken();
    if (!accessToken) {
      throw new ApiClientError(401, "unauthorized", "Sign-in required");
    }
    return postJson<T>(
      `https://cognito-idp.${this.deps.region}.amazonaws.com/`,
      {
        "Content-Type": "application/x-amz-json-1.1",
        "X-Amz-Target": `AWSCognitoIdentityProviderService.${operation}`,
      },
      { AccessToken: accessToken, ...body },
      this.deps.fetchImpl,
    );
  }
}
