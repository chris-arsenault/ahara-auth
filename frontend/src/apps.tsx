import { ExternalLink } from "lucide-react";
import type { AccountApi } from "./accountApi";
import { useAsyncAction, useAsyncData } from "./hooks";
import type { AppEntry, AppPolicy } from "./types";
import { ErrorNotice, LoadingNotice, Panel } from "./ui";

export type AppsApi = Pick<AccountApi, "listApps" | "addApp" | "removeApp">;

const policyLabels: Record<AppPolicy, string> = {
  open: "Open to every account",
  "self-serve": "Self-serve",
  granted: "Granted by an operator",
  hidden: "Granted by an operator",
};

export function AppsView({ api }: { api: AppsApi }) {
  const { state, reload } = useAsyncData(api.listApps);
  const action = useAsyncAction();

  async function change(app: AppEntry) {
    const ok = await action.run(
      () => (app.granted ? api.removeApp(app.key) : api.addApp(app.key)),
      `Unable to ${app.granted ? "remove" : "add"} ${app.name}`,
    );
    if (ok) {
      reload();
    }
  }

  return (
    <Panel
      title="Your apps"
      description="Apps your Ahara account can sign in to. Self-serve apps can be added or removed here."
      actions={null}
    >
      <ErrorNotice message={action.error} />
      {state.status === "loading" ? (
        <LoadingNotice label="Loading apps" />
      ) : null}
      {state.status === "error" ? (
        <ErrorNotice message={state.message} />
      ) : null}
      {state.status === "ready" ? (
        <AppList apps={state.value} busy={action.busy} onChange={change} />
      ) : null}
    </Panel>
  );
}

function AppList({
  apps,
  busy,
  onChange,
}: {
  apps: AppEntry[];
  busy: boolean;
  onChange: (app: AppEntry) => void;
}) {
  if (apps.length === 0) {
    return <p className="empty">No apps are available to this account yet.</p>;
  }
  return (
    <ul className="item-list">
      {apps.map((app) => (
        <li key={app.key} className="item-row">
          <div className="item-main">
            <AppName app={app} />
            <span className="item-meta">{policyLabels[app.policy]}</span>
          </div>
          <span
            className={app.granted ? "badge badge-good" : "badge badge-muted"}
          >
            {app.granted ? "Has access" : "Not added"}
          </span>
          {app.selfServe ? (
            <button
              className={app.granted ? "button button-quiet" : "button"}
              type="button"
              disabled={busy}
              aria-label={`${app.granted ? "Remove" : "Add"} ${app.name}`}
              onClick={() => onChange(app)}
            >
              {app.granted ? "Remove" : "Add"}
            </button>
          ) : (
            <span className="item-action-spacer" />
          )}
        </li>
      ))}
    </ul>
  );
}

function AppName({ app }: { app: AppEntry }) {
  if (!app.url) {
    return <strong>{app.name}</strong>;
  }
  return (
    <a className="app-link" href={app.url}>
      <strong>{app.name}</strong>
      <ExternalLink aria-hidden="true" size={14} />
    </a>
  );
}
