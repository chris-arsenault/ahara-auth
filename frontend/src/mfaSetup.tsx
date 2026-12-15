import { ShieldCheck } from "lucide-react";
import { QRCodeSVG } from "qrcode.react";
import { useMemo, useState, type FormEvent } from "react";
import type { MfaApi } from "./cognitoUser";
import { useAsyncAction } from "./hooks";
import { buildTotpSetupUri, TOTP_ISSUER } from "./totp";
import { ErrorNotice } from "./ui";

type Step =
  { kind: "start" } | { kind: "verify"; secret: string } | { kind: "done" };

export function MfaSetupView({
  mfa,
  username,
  enrolled,
  onEnrolled,
}: {
  mfa: MfaApi;
  username: string;
  enrolled: boolean;
  onEnrolled: () => void;
}) {
  const [step, setStep] = useState<Step>({ kind: "start" });
  const action = useAsyncAction();

  async function start() {
    await action.run(async () => {
      const secret = await mfa.associateSoftwareToken();
      setStep({ kind: "verify", secret });
    }, "Unable to start authenticator setup");
  }

  async function verify(code: string, deviceName: string) {
    const ok = await action.run(async () => {
      await mfa.verifySoftwareToken(code, deviceName);
      await mfa.preferSoftwareToken();
    }, "Unable to verify the code");
    if (ok) {
      setStep({ kind: "done" });
      onEnrolled();
    }
  }

  function cancel() {
    setStep({ kind: "start" });
  }

  if (step.kind === "verify") {
    return (
      <VerifyStep
        secret={step.secret}
        username={username}
        busy={action.busy}
        error={action.error}
        onVerify={verify}
        onCancel={cancel}
      />
    );
  }
  return (
    <div className="stack">
      {step.kind === "done" || enrolled ? (
        <p className="notice notice-good">
          <ShieldCheck aria-hidden="true" size={16} />
          An authenticator app is set up for this account.
        </p>
      ) : (
        <p>
          Use an authenticator app such as 1Password, Google Authenticator or
          Authy to produce a six-digit code when you sign in.
        </p>
      )}
      <ErrorNotice message={action.error} />
      <div className="form-actions">
        <button
          className="button"
          type="button"
          disabled={action.busy}
          onClick={() => void start()}
        >
          {enrolled || step.kind === "done"
            ? "Replace authenticator app"
            : "Set up authenticator app"}
        </button>
      </div>
    </div>
  );
}

/** QR code of the otpauth URI, plus the secret for manual entry. */
function TotpSecret({
  secret,
  username,
}: {
  secret: string;
  username: string;
}) {
  const uri = useMemo(
    () =>
      buildTotpSetupUri({
        issuer: TOTP_ISSUER,
        accountName: username,
        secretCode: secret,
      }),
    [secret, username],
  );
  return (
    <>
      <p>Scan this code with your authenticator app, or enter the key.</p>
      <div className="mfa-qr">
        <QRCodeSVG
          aria-label="Authenticator setup QR code"
          level="M"
          marginSize={4}
          role="img"
          size={180}
          value={uri}
        />
      </div>
      <div className="mfa-secret">
        <span>Setup key</span>
        <code>{secret}</code>
      </div>
    </>
  );
}

function VerifyStep({
  secret,
  username,
  busy,
  error,
  onVerify,
  onCancel,
}: {
  secret: string;
  username: string;
  busy: boolean;
  error: string | null;
  onVerify: (code: string, deviceName: string) => Promise<void>;
  onCancel: () => void;
}) {
  const [code, setCode] = useState("");
  const [deviceName, setDeviceName] = useState("Authenticator app");

  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    void onVerify(code.trim(), deviceName.trim() || "Authenticator app");
  }

  return (
    <form className="form" onSubmit={submit}>
      <TotpSecret secret={secret} username={username} />
      <label className="field">
        <span>Code from the app</span>
        <input
          autoComplete="one-time-code"
          inputMode="numeric"
          value={code}
          onChange={(event) => setCode(event.currentTarget.value)}
        />
      </label>
      <label className="field">
        <span>Device name</span>
        <input
          value={deviceName}
          onChange={(event) => setDeviceName(event.currentTarget.value)}
        />
      </label>
      <ErrorNotice message={error} />
      <div className="form-actions">
        <button
          className="button"
          type="submit"
          disabled={busy || !code.trim()}
        >
          Verify and turn on
        </button>
        <button
          className="button button-quiet"
          type="button"
          onClick={onCancel}
        >
          Cancel
        </button>
      </div>
    </form>
  );
}
