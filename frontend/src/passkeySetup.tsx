import { Fingerprint, ShieldCheck } from "lucide-react";
import { useState } from "react";
import type { MfaApi, PasskeyCredential } from "./cognitoUser";
import { useAsyncAction, useAsyncData } from "./hooks";
import { ConfirmButton, ErrorNotice, LoadingNotice, Panel } from "./ui";

export type PasskeySetupResult =
  "idle" | "ready" | "missing" | { error: string };

function formatDate(epochSeconds: number | null) {
  if (epochSeconds === null) {
    return null;
  }
  return new Date(epochSeconds * 1000).toLocaleDateString(undefined, {
    year: "numeric",
    month: "short",
    day: "numeric",
  });
}

function PasskeyList({
  credentials,
  busy,
  onDelete,
}: {
  credentials: PasskeyCredential[];
  busy: boolean;
  onDelete: (credentialId: string) => void;
}) {
  if (!credentials.length) {
    return <p className="muted">No passkeys added yet.</p>;
  }
  const label =
    credentials.length === 1
      ? "1 passkey registered on this account."
      : `${credentials.length} passkeys registered on this account.`;
  return (
    <div className="stack">
      <p className="notice notice-good" role="status">
        <ShieldCheck aria-hidden="true" size={16} />
        {label}
      </p>
      <ul className="item-list" aria-label="Registered passkeys">
        {credentials.map((cred) => {
          const added = formatDate(cred.createdAt);
          return (
            <li key={cred.credentialId} className="item-row">
              <div className="item-main">
                <strong>{cred.friendlyName}</strong>
                {added && <span className="item-meta">Added {added}</span>}
              </div>
              <ConfirmButton
                label="Remove"
                confirmLabel="Confirm remove"
                subject={cred.friendlyName}
                value={cred.credentialId}
                disabled={busy}
                onConfirm={onDelete}
              />
            </li>
          );
        })}
      </ul>
    </div>
  );
}

function PasskeyActions({
  busy,
  showRetry,
  onAdd,
  onRetry,
}: {
  busy: boolean;
  showRetry: boolean;
  onAdd: () => void;
  onRetry: () => void;
}) {
  return (
    <div className="form-actions">
      <button className="button" type="button" disabled={busy} onClick={onAdd}>
        Add passkey
      </button>
      {showRetry && (
        <button
          className="button button-quiet"
          type="button"
          disabled={busy}
          onClick={onRetry}
        >
          Retry setup
        </button>
      )}
    </div>
  );
}

export function PasskeySetup({
  onAddPasskey,
  finishSetup,
  listPasskeys,
  deletePasskey,
  initialResult,
}: {
  onAddPasskey: () => Promise<void>;
  finishSetup: MfaApi["finishPasskeySetup"];
  listPasskeys: MfaApi["listPasskeys"];
  deletePasskey: MfaApi["deletePasskey"];
  initialResult: PasskeySetupResult;
}) {
  const [result, setResult] = useState(initialResult);
  const { state, reload } = useAsyncData(listPasskeys);
  const action = useAsyncAction();
  const setupError = typeof result === "object" ? result.error : null;

  function add() {
    action.run(onAddPasskey, "Unable to add a passkey");
  }

  function retry() {
    setResult("idle");
    action.run(async () => {
      const ready = await finishSetup();
      setResult(ready ? "ready" : "missing");
      reload();
    }, "Unable to finish passkey setup");
  }

  function remove(credentialId: string) {
    action.run(async () => {
      await deletePasskey(credentialId);
      setResult("idle");
      reload();
    }, "Unable to remove passkey");
  }

  return (
    <Panel
      title="Passkeys"
      icon={Fingerprint}
      description="Sign in with a passkey saved on your device or in a password manager."
    >
      {result === "ready" && (
        <p className="notice notice-good" role="status">
          Passkey sign-in is ready.
        </p>
      )}
      {result === "missing" && <p role="status">No passkey was saved.</p>}
      {state.status === "loading" && <LoadingNotice label="Loading passkeys" />}
      {state.status === "error" && <ErrorNotice message={state.message} />}
      {state.status === "ready" && (
        <PasskeyList
          credentials={state.value}
          busy={action.busy}
          onDelete={remove}
        />
      )}
      <ErrorNotice message={action.error ?? setupError} />
      <PasskeyActions
        busy={action.busy}
        showRetry={typeof initialResult === "object" && result !== "ready"}
        onAdd={add}
        onRetry={retry}
      />
    </Panel>
  );
}
