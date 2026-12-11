import { describe, expect, it } from "vitest";
import { buildTotpSetupUri, TOTP_ISSUER } from "./totp";

describe("TOTP setup URI", () => {
  it("builds a scanner-compatible otpauth URI from the Cognito setup secret", () => {
    expect(
      buildTotpSetupUri({
        issuer: TOTP_ISSUER,
        accountName: "chris",
        secretCode: "ABCD EFGH IJKL MNOP",
      }),
    ).toBe(
      "otpauth://totp/Ahara:chris?secret=ABCDEFGHIJKLMNOP&issuer=Ahara&algorithm=SHA1&digits=6&period=30",
    );
  });

  it("encodes account names and falls back to the issuer", () => {
    expect(
      buildTotpSetupUri({ issuer: " ", accountName: "", secretCode: "AB" }),
    ).toBe(
      "otpauth://totp/Ahara:Ahara?secret=AB&issuer=Ahara&algorithm=SHA1&digits=6&period=30",
    );
    expect(
      buildTotpSetupUri({
        issuer: "Ahara",
        accountName: "a b@x",
        secretCode: "AB",
      }),
    ).toContain("otpauth://totp/Ahara:a%20b%40x?");
  });
});
