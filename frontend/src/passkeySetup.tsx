import { Fingerprint } from "lucide-react";
import { useState } from "react";
import type { MfaApi } from "./cognitoUser";
import { useAsyncAction } from "./hooks";
import { ErrorNotice, Panel } from "./ui";

export type PasskeySetupResult =
  "idle" | "ready" | "missing" | { error: string };

export function PasskeySetup({
  onAddPasskey,
  finishSetup,
  initialResult,
}: {
  onAddPasskey: () => Promise<void>;
  finishSetup: MfaApi["finishPasskeySetup"];
  initialResult: PasskeySetupResult;
}) {
  const [result, setResult] = useState(initialResult);
  const action = useAsyncAction();
  const setupError = typeof result === "object" ? result.error : null;

  function retry() {
    setResult("idle");
    action.run(async () => {
      setResult((await finishSetup()) ? "ready" : "missing");
    }, "Unable to finish passkey setup");
  }

  return (
    <Panel
      title="Passkeys"
      icon={Fingerprint}
      description="Sign in with a passkey saved on your device or in a password manager."
    >
      {result === "ready" && <p role="status">Passkey sign-in is ready.</p>}
      {result === "missing" && <p role="status">No passkey was saved.</p>}
      <ErrorNotice message={action.error ?? setupError} />
      <div className="form-actions">
        <button
          className="button"
          type="button"
          disabled={action.busy}
          onClick={() => action.run(onAddPasskey, "Unable to add a passkey")}
        >
          Add passkey
        </button>
        {typeof initialResult === "object" && result !== "ready" && (
          <button
            className="button button-quiet"
            type="button"
            disabled={action.busy}
            onClick={retry}
          >
            Retry setup
          </button>
        )}
      </div>
    </Panel>
  );
}
