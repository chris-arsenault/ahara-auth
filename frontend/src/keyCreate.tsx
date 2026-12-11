import { Copy, KeyRound, TriangleAlert } from "lucide-react";
import { useState, type FormEvent } from "react";
import type { AccountApi } from "./accountApi";
import { useAsyncAction } from "./hooks";
import {
  blankKeyDraft,
  EXPIRY_CHOICES,
  KEY_NAME_MAX,
  keyDraftProblem,
  keyRequestFromDraft,
  type KeyDraft,
} from "./keyModel";
import type { AppEntry, CreatedApiKey } from "./types";
import { ErrorNotice } from "./ui";

export function CreateKeyForm({
  apps,
  api,
  onCreated,
}: {
  apps: AppEntry[];
  api: Pick<AccountApi, "createKey">;
  onCreated: (key: CreatedApiKey) => void;
}) {
  const [draft, setDraft] = useState<KeyDraft>(blankKeyDraft);
  const [problem, setProblem] = useState<string | null>(null);
  const action = useAsyncAction();

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const found = keyDraftProblem(draft);
    setProblem(found);
    if (found) {
      return;
    }
    await action.run(async () => {
      const created = await api.createKey(keyRequestFromDraft(draft));
      setDraft(blankKeyDraft());
      onCreated(created);
    }, "Unable to create key");
  }

  if (apps.length === 0) {
    return (
      <p className="empty">
        None of your apps accept API keys yet. Keys can target apps you have
        access to that have a web address.
      </p>
    );
  }
  return (
    <form className="form" onSubmit={submit} noValidate>
      <KeyDraftFields apps={apps} draft={draft} setDraft={setDraft} />
      <ErrorNotice message={problem ?? action.error} />
      <div className="form-actions">
        <button className="button" type="submit" disabled={action.busy}>
          <KeyRound aria-hidden="true" size={16} />
          Create key
        </button>
      </div>
    </form>
  );
}

function KeyDraftFields({
  apps,
  draft,
  setDraft,
}: {
  apps: AppEntry[];
  draft: KeyDraft;
  setDraft: (draft: KeyDraft) => void;
}) {
  function toggleApp(key: string) {
    const chosen = draft.apps.includes(key)
      ? draft.apps.filter((app) => app !== key)
      : [...draft.apps, key];
    setDraft({ ...draft, apps: chosen });
  }

  return (
    <>
      <label className="field">
        <span>Name</span>
        <input
          value={draft.name}
          maxLength={KEY_NAME_MAX}
          onChange={(event) =>
            setDraft({ ...draft, name: event.currentTarget.value })
          }
        />
      </label>
      <fieldset className="field-group">
        <legend>Apps</legend>
        {apps.map((app) => (
          <label key={app.key} className="check">
            <input
              type="checkbox"
              checked={draft.apps.includes(app.key)}
              onChange={() => toggleApp(app.key)}
            />
            {app.name}
          </label>
        ))}
      </fieldset>
      <label className="field">
        <span>Expires after</span>
        <select
          value={draft.expiresInDays}
          onChange={(event) =>
            setDraft({
              ...draft,
              expiresInDays: Number(event.currentTarget.value),
            })
          }
        >
          {EXPIRY_CHOICES.map((days) => (
            <option key={days} value={days}>
              {days} days
            </option>
          ))}
        </select>
      </label>
      <label className="field">
        <span>Scopes (optional, comma-separated)</span>
        <input
          value={draft.scopes}
          onChange={(event) =>
            setDraft({ ...draft, scopes: event.currentTarget.value })
          }
        />
      </label>
    </>
  );
}

/** Shows a newly created key exactly once; dismissing it discards it. */
export function CreatedKeyNotice({
  created,
  onDismiss,
}: {
  created: CreatedApiKey;
  onDismiss: () => void;
}) {
  const [copied, setCopied] = useState<"idle" | "copied" | "failed">("idle");

  async function copy() {
    try {
      await navigator.clipboard.writeText(created.key);
      setCopied("copied");
    } catch {
      setCopied("failed");
    }
  }

  return (
    <section className="panel created-key" aria-label="New API key">
      <h2>
        <TriangleAlert aria-hidden="true" size={18} />
        Copy your new key now
      </h2>
      <p>
        This is the only time <strong>{created.name}</strong> is shown. It
        cannot be shown again. If you lose it, revoke it and create a new key.
      </p>
      <div className="key-value">
        <code data-testid="created-key">{created.key}</code>
        <button className="button" type="button" onClick={() => void copy()}>
          <Copy aria-hidden="true" size={16} />
          {copied === "copied" ? "Copied" : "Copy"}
        </button>
      </div>
      {copied === "failed" ? (
        <ErrorNotice message="Copy failed. Select the key and copy it by hand." />
      ) : null}
      <div className="form-actions">
        <button
          className="button button-quiet"
          type="button"
          onClick={onDismiss}
        >
          I have saved it
        </button>
      </div>
    </section>
  );
}
