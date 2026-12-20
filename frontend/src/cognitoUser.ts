/**
 * Email and MFA enrollment against the Cognito user API, authorized by the signed-in
 * user's access token (scope aws.cognito.signin.user.admin). No SDK.
 */
import { ApiClientError, postJson, type FetchLike } from "./apiCore";

export type EmailStatus = { address: string; verified: boolean };
export type EmailApi = {
  getEmail: () => Promise<EmailStatus>;
  addEmail: (address: string) => Promise<void>;
  resendEmailCode: () => Promise<void>;
  verifyEmail: (code: string) => Promise<void>;
};

export type CognitoUserApi = MfaApi & EmailApi;

export type PasskeyCredential = {
  credentialId: string;
  friendlyName: string;
  createdAt: number | null;
};

export type MfaApi = {
  /** Starts enrollment and returns the TOTP secret. */
  associateSoftwareToken: () => Promise<string>;
  /** Confirms the first code from the authenticator app. */
  verifySoftwareToken: (code: string, deviceName: string) => Promise<void>;
  /** Makes TOTP the enabled, preferred MFA method. */
  preferSoftwareToken: () => Promise<void>;
  /** Confirms a passkey exists and enables its use alongside authenticator MFA. */
  finishPasskeySetup: () => Promise<boolean>;
  /** Lists passkeys registered on the signed-in account. */
  listPasskeys: () => Promise<PasskeyCredential[]>;
  /** Removes a registered passkey by credential ID. */
  deletePasskey: (credentialId: string) => Promise<void>;
};

export type CognitoUserDeps = {
  region: string;
  getAccessToken: () => Promise<string | null>;
  fetchImpl: FetchLike;
};

export class CognitoUserClient implements CognitoUserApi {
  private readonly deps: CognitoUserDeps;

  constructor(deps: CognitoUserDeps) {
    this.deps = deps;
  }

  getEmail = async (): Promise<EmailStatus> => {
    const { UserAttributes } = await this.call<{
      UserAttributes: { Name: string; Value: string }[];
    }>("GetUser", {});
    const address =
      UserAttributes.find((attr) => attr.Name === "email")?.Value ?? "";
    const verified = UserAttributes.some(
      (attr) => attr.Name === "email_verified" && attr.Value === "true",
    );
    return { address, verified: Boolean(address) && verified };
  };

  addEmail = async (address: string) => {
    // AutoVerifiedAttributes sends the initial code on update.
    await this.call("UpdateUserAttributes", {
      UserAttributes: [{ Name: "email", Value: address }],
    });
  };

  resendEmailCode = async () => {
    await this.call("GetUserAttributeVerificationCode", {
      AttributeName: "email",
    });
  };

  verifyEmail = async (code: string) => {
    await this.call("VerifyUserAttribute", {
      AttributeName: "email",
      Code: code,
    });
  };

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

  listPasskeys = async (): Promise<PasskeyCredential[]> => {
    const { Credentials = [] } = await this.call<
      Partial<{
        Credentials: Partial<{
          CredentialId: string;
          FriendlyCredentialName: string;
          CreatedAt: number;
        }>[];
      }>
    >("ListWebAuthnCredentials", { MaxResults: 20 });
    return Credentials.flatMap((cred) =>
      cred.CredentialId
        ? [
            {
              credentialId: cred.CredentialId,
              friendlyName: cred.FriendlyCredentialName || "Passkey",
              createdAt:
                typeof cred.CreatedAt === "number" ? cred.CreatedAt : null,
            },
          ]
        : [],
    );
  };

  deletePasskey = async (credentialId: string) => {
    await this.call("DeleteWebAuthnCredential", {
      CredentialId: credentialId,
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
