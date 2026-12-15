import { PageHeading } from "./frame";
import { UserPlus } from "lucide-react";
import { useCallback, useState, type FormEvent } from "react";
import { AuthorizationEditor } from "./appAuthorizationsEditor";
import {
  appSummary,
  blankDraft,
  BREAK_GLASS_USERNAME,
  buildCatalog,
  draftFromUser,
  upsertRequestFromDraft,
  type AppAuthorizationsApi,
  type CatalogApp,
  type Draft,
} from "./appAuthorizationsTypes";
import { useAsyncAction, useAsyncData } from "./hooks";
import type { AccountUser } from "./types";
import { ConfirmButton, ErrorNotice, LoadingNotice } from "./ui";

/** Loads users and the app catalog; runs list, edit and delete actions. */
function useAccountsAdmin(apiClient: AppAuthorizationsApi) {
  const load = useCallback(async () => {
    const [users, apps] = await Promise.all([
      apiClient.listUsers(),
      apiClient.listAppCatalog(),
    ]);
    return { users, catalog: buildCatalog(apps, users) };
  }, [apiClient]);
  const { state, reload } = useAsyncData(load);
  const [editing, setEditing] = useState<Draft | null>(null);
  const action = useAsyncAction();

  async function runAction(work: () => Promise<unknown>) {
    if (await action.run(work)) {
      reload();
    }
  }

  function startAdd() {
    setEditing(blankDraft());
  }

  function startEdit(user: AccountUser) {
    setEditing(draftFromUser(user));
  }

  function cancelEdit() {
    setEditing(null);
  }

  async function deleteUser(username: string) {
    await runAction(() => apiClient.deleteUser(username));
  }

  async function saveUser(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const draft = editing;
    if (!draft) {
      return;
    }
    await runAction(async () => {
      await apiClient.upsertUser(
        draft.username.trim(),
        upsertRequestFromDraft(draft),
      );
      setEditing(null);
    });
  }

  return {
    state,
    editing,
    setEditing,
    action,
    startAdd,
    startEdit,
    cancelEdit,
    deleteUser,
    saveUser,
  };
}

/** Operator administration of accounts and their app grants. */
export function AppAuthorizationsView({
  apiClient,
}: {
  apiClient: AppAuthorizationsApi;
}) {
  const admin = useAccountsAdmin(apiClient);
  const { state, editing, action } = admin;

  return (
    <>
      <PageHeading title="Accounts">
        Add users and manage their app permissions.
      </PageHeading>
      <section className="panel" aria-label="Accounts">
        <ErrorNotice message={action.error} />
        {state.status === "loading" ? (
          <LoadingNotice label="Loading users" />
        ) : null}
        {state.status === "error" ? (
          <ErrorNotice message={state.message} />
        ) : null}
        {state.status === "ready" ? (
          <div className="admin-grid">
            <UserList
              users={state.value.users}
              busy={action.busy}
              onAdd={admin.startAdd}
              onEdit={admin.startEdit}
              onDelete={admin.deleteUser}
            />
            {editing ? (
              <AuthorizationEditor
                draft={editing}
                catalog={state.value.catalog}
                busy={action.busy}
                setDraft={admin.setEditing}
                onCancel={admin.cancelEdit}
                onSubmit={admin.saveUser}
              />
            ) : (
              <Catalog catalog={state.value.catalog} />
            )}
          </div>
        ) : null}
      </section>
    </>
  );
}

function UserList({
  users,
  busy,
  onAdd,
  onEdit,
  onDelete,
}: {
  users: AccountUser[];
  busy: boolean;
  onAdd: () => void;
  onEdit: (user: AccountUser) => void;
  onDelete: (username: string) => void;
}) {
  return (
    <section className="admin-column" aria-label="Users">
      <div className="admin-column-heading">
        <h2>Users</h2>
        <button className="button button-quiet" type="button" onClick={onAdd}>
          <UserPlus aria-hidden="true" size={15} />
          Add
        </button>
      </div>
      <ul className="item-list">
        {users.map((user) => (
          <li key={user.username} className="item-row">
            <div className="item-main">
              <strong>{user.username}</strong>
              <span className="item-meta">
                {[user.displayName, user.email].filter(Boolean).join(" · ")}
              </span>
              <small className="item-meta">{appSummary(user)}</small>
            </div>
            <div className="admin-actions">
              <button
                className="button button-quiet"
                type="button"
                aria-label={`Edit ${user.username}`}
                onClick={() => onEdit(user)}
              >
                Edit
              </button>
              <ConfirmButton
                label="Delete"
                confirmLabel="Confirm delete"
                subject={user.username}
                value={user.username}
                disabled={busy || user.username === BREAK_GLASS_USERNAME}
                onConfirm={onDelete}
              />
            </div>
          </li>
        ))}
      </ul>
    </section>
  );
}

function Catalog({ catalog }: { catalog: CatalogApp[] }) {
  return (
    <section className="admin-column" aria-label="Applications">
      <h2>Applications</h2>
      <ul className="item-list">
        {catalog.map((app) => (
          <li key={app.key} className="item-row">
            <div className="item-main">
              <strong>{app.label}</strong>
              <span className="item-meta">{app.key}</span>
            </div>
          </li>
        ))}
      </ul>
    </section>
  );
}
