import { Plus, Save, X } from "lucide-react";
import { useEffect, useRef, useState, type FormEvent } from "react";
import {
  DEFAULT_ROLE,
  ROLES,
  type CatalogApp,
  type Draft,
} from "./appAuthorizationsTypes";

// On phones the editor follows the user list, potentially below the fold.
function EditorHeading({ username }: { username: string | null }) {
  const heading = useRef<HTMLHeadingElement>(null);
  useEffect(() => {
    heading.current?.focus();
  }, [username]);

  return (
    <h2 tabIndex={-1} ref={heading}>
      {username === null ? "Add user" : `Edit ${username}`}
    </h2>
  );
}

export function AuthorizationEditor({
  draft,
  catalog,
  busy,
  setDraft,
  onCancel,
  onSubmit,
}: {
  draft: Draft;
  catalog: CatalogApp[];
  busy: boolean;
  setDraft: (draft: Draft) => void;
  onCancel: () => void;
  onSubmit: (event: FormEvent<HTMLFormElement>) => void;
}) {
  function patch(field: "username" | "email" | "displayName" | "password") {
    return (event: FormEvent<HTMLInputElement>) =>
      setDraft({ ...draft, [field]: event.currentTarget.value });
  }

  return (
    <form className="form admin-column" onSubmit={onSubmit}>
      <EditorHeading username={draft.isNew ? null : draft.username} />
      <label className="field">
        <span>Username</span>
        <input
          required
          disabled={!draft.isNew}
          value={draft.username}
          onChange={patch("username")}
        />
      </label>
      <label className="field">
        <span>Email</span>
        <input type="email" value={draft.email} onChange={patch("email")} />
      </label>
      <label className="field">
        <span>Display name</span>
        <input value={draft.displayName} onChange={patch("displayName")} />
      </label>
      {draft.isNew ? (
        <label className="field">
          <span>Initial password (optional)</span>
          <input
            minLength={8}
            type="password"
            autoComplete="new-password"
            value={draft.password}
            onChange={patch("password")}
          />
        </label>
      ) : null}
      <AppAccessFields draft={draft} catalog={catalog} setDraft={setDraft} />
      <div className="form-actions">
        <button className="button" type="submit" disabled={busy}>
          <Save aria-hidden="true" size={15} />
          Save
        </button>
        <button
          className="button button-quiet"
          type="button"
          onClick={onCancel}
        >
          <X aria-hidden="true" size={15} />
          Cancel
        </button>
      </div>
    </form>
  );
}

/** Keeps an existing role selectable even when it is not a standard one. */
function roleOptions(current: string) {
  return ROLES.includes(current) ? ROLES : [current, ...ROLES];
}

function AppAccessFields({
  draft,
  catalog,
  setDraft,
}: {
  draft: Draft;
  catalog: CatalogApp[];
  setDraft: (draft: Draft) => void;
}) {
  const known = new Set(catalog.map((app) => app.key));
  const rows = [
    ...catalog,
    ...Object.keys(draft.apps)
      .filter((key) => !known.has(key))
      .map((key) => ({ key, label: key })),
  ];

  function toggleApp(key: string) {
    const apps = { ...draft.apps };
    if (apps[key]) {
      delete apps[key];
    } else {
      apps[key] = DEFAULT_ROLE;
    }
    setDraft({ ...draft, apps });
  }

  function setRole(key: string, role: string) {
    setDraft({ ...draft, apps: { ...draft.apps, [key]: role } });
  }

  function addOther(key: string) {
    if (!draft.apps[key]) {
      setDraft({ ...draft, apps: { ...draft.apps, [key]: DEFAULT_ROLE } });
    }
  }

  return (
    <fieldset className="field-group">
      <legend>App access</legend>
      {rows.map((app) => (
        <div key={app.key} className="app-auth-row">
          <label className="check">
            <input
              type="checkbox"
              checked={Boolean(draft.apps[app.key])}
              onChange={() => toggleApp(app.key)}
            />
            {app.label}
          </label>
          {draft.apps[app.key] ? (
            <select
              aria-label={`Role for ${app.label}`}
              value={draft.apps[app.key]}
              onChange={(event) => setRole(app.key, event.currentTarget.value)}
            >
              {roleOptions(draft.apps[app.key]).map((role) => (
                <option key={role} value={role}>
                  {role}
                </option>
              ))}
            </select>
          ) : null}
        </div>
      ))}
      <OtherAppRow onAdd={addOther} />
    </fieldset>
  );
}

/** Grants an app key that is not in the catalog yet. */
function OtherAppRow({ onAdd }: { onAdd: (key: string) => void }) {
  const [otherKey, setOtherKey] = useState("");

  function add() {
    const key = otherKey.trim();
    if (key) {
      onAdd(key);
    }
    setOtherKey("");
  }

  return (
    <div className="app-auth-row">
      <input
        aria-label="Other app key"
        placeholder="Other app key"
        value={otherKey}
        onChange={(event) => setOtherKey(event.currentTarget.value)}
      />
      <button className="button button-quiet" type="button" onClick={add}>
        <Plus aria-hidden="true" size={15} />
        Add app
      </button>
    </div>
  );
}
