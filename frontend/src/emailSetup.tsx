import { Mail } from "lucide-react";
import { useState, type FormEvent } from "react";
import { ApiClientError } from "./apiCore";
import type { EmailApi } from "./cognitoUser";
import { useAsyncAction, useAsyncData } from "./hooks";
import { ErrorNotice, Panel } from "./ui";

export function EmailSetup({ api }: { api: EmailApi }) {
  const { state, reload } = useAsyncData(api.getEmail);
  return (
    <Panel
      title="Sign-in and password recovery"
      icon={Mail}

      description={null}
    >
      {state.status === "loading" && <p role="status">Loading your email…</p>}
      {state.status === "error" && (
        <div className="notice notice-error" role="alert">
          Could not load your email address.
          <button
            className="button button-quiet"
            type="button"
            onClick={reload}
          >
            Retry
          </button>
        </div>
      )}
      {state.status === "ready" &&
        (state.value.verified ? (
          <p className="notice notice-good" role="status">
            <span className="email-address">
              Verified email · {state.value.address}
            </span>
          </p>
        ) : (
          <>
            <p>
              Verify your email to sign in with it and reset your password. Your
              username will still work.
            </p>
            <Enrollment
              api={api}
              initialAddress={state.value.address}
              onVerified={reload}
            />
          </>
        ))}
    </Panel>
  );
}

type EnrollmentProps = {
  api: EmailApi;
  initialAddress: string;
  onVerified: () => void;
};

function Enrollment({ api, initialAddress, onVerified }: EnrollmentProps) {
  const [address, setAddress] = useState(initialAddress);
  const [editing, setEditing] = useState(!initialAddress);
  const [sent, setSent] = useState("");
  const action = useAsyncAction();
  function add(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const email = String(new FormData(event.currentTarget).get("email")).trim();
    return action.run(async () => {
      if (email === address) await api.resendEmailCode();
      else await emailAction(() => api.addEmail(email));
      setAddress(email);
      setSent("Code sent");
      setEditing(false);
    });
  }
  function edit() {
    action.clearError();
    setEditing(true);
  }
  function resend() {
    setSent("");
    return action.run(async () => {
      await api.resendEmailCode();
      setSent("New code sent");
    });
  }
  function verify(code: string) {
    return action.run(async () => {
      await emailAction(() => api.verifyEmail(code));
      onVerified();
    });
  }
  if (editing) {
    return (
      <form className="form email-form" method="post" onSubmit={add}>
        <label className="field">
          <span>Email address</span>
          <input
            type="email"
            name="email"
            autoComplete="email"
            required
            defaultValue={address}
            readOnly={action.busy}
          />
        </label>
        <ErrorNotice message={action.error} />
        <div className="form-actions">
          <button className="button" disabled={action.busy}>
            Send verification code
          </button>
        </div>
      </form>
    );
  }
  return (
    <CodeForm
      address={address}
      sent={sent}
      busy={action.busy}
      error={action.error}
      verify={verify}
      resend={resend}
      edit={edit}
    />
  );
}

function CodeForm({
  address,
  sent,
  busy,
  error,
  verify,
  resend,
  edit,
}: {
  address: string;
  sent: string;
  busy: boolean;
  error: string | null;
  verify: (code: string) => void;
  resend: () => void;
  edit: () => void;
}) {
  const [code, setCode] = useState("");
  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    verify(code.trim());
  }
  return (
    <form className="form email-form" method="post" onSubmit={submit}>
      <div className="email-address" role="status">
        {sent
          ? `${sent} to ${address}.`
          : `Waiting for verification of ${address}.`}
      </div>
      <label className="field">
        <span>Email verification code</span>
        <input
          inputMode="numeric"
          autoComplete="one-time-code"
          required
          value={code}
          onChange={(event) => setCode(event.target.value)}
          readOnly={busy}
        />
      </label>
      <ErrorNotice message={error} />
      <div className="form-actions">
        <button className="button" disabled={busy || !code.trim()}>
          Verify email
        </button>
        <button
          type="button"
          className="button button-quiet"
          disabled={busy}
          onClick={() => {
            setCode("");
            resend();
          }}
        >
          Resend code
        </button>
        <button
          type="button"
          className="button button-quiet"
          disabled={busy}
          onClick={edit}
        >
          Correct address
        </button>
      </div>
    </form>
  );
}

async function emailAction(action: () => Promise<void>) {
  try {
    await action();
  } catch (error) {
    if (error instanceof ApiClientError) {
      switch (error.code) {
        case "AliasExistsException":
          throw new Error(
            "That email is already in use. Choose another address.",
          );
        case "CodeMismatchException":
        case "ExpiredCodeException":
          throw new Error(
            "Check the latest code in your email or request a new one.",
          );
      }
    }
    throw error;
  }
}
