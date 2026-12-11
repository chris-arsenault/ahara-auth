import { useState } from "react";
import type { AccountApi } from "./accountApi";
import { useAsyncData } from "./hooks";
import { CreateKeyForm, CreatedKeyNotice } from "./keyCreate";
import { KeyList } from "./keyList";
import { keyEligibleApps } from "./keyModel";
import type { CreatedApiKey } from "./types";
import { ErrorNotice, LoadingNotice, Panel } from "./ui";

export type KeysApi = Pick<
  AccountApi,
  "listKeys" | "createKey" | "revokeKey" | "listApps"
>;

export function KeysView({ api }: { api: KeysApi }) {
  const keys = useAsyncData(api.listKeys);
  const apps = useAsyncData(api.listApps);
  const [created, setCreated] = useState<CreatedApiKey | null>(null);

  function onCreated(key: CreatedApiKey) {
    setCreated(key);
    keys.reload();
  }

  /** Discards the only copy of the new key held by the app. */
  function dismissCreated() {
    setCreated(null);
  }

  return (
    <div className="stack">
      {created ? (
        <CreatedKeyNotice created={created} onDismiss={dismissCreated} />
      ) : null}
      <Panel
        title="API keys"
        description="Keys let scripts and coding agents call Ahara apps as you."
        actions={null}
      >
        <UsageNote />
        {keys.state.status === "loading" ? (
          <LoadingNotice label="Loading keys" />
        ) : null}
        {keys.state.status === "error" ? (
          <ErrorNotice message={keys.state.message} />
        ) : null}
        {keys.state.status === "ready" ? (
          <KeyList keys={keys.state.value} api={api} onChanged={keys.reload} />
        ) : null}
      </Panel>
      <Panel title="Create a key" description={null} actions={null}>
        {apps.state.status === "loading" ? (
          <LoadingNotice label="Loading apps" />
        ) : null}
        {apps.state.status === "error" ? (
          <ErrorNotice message={apps.state.message} />
        ) : null}
        {apps.state.status === "ready" ? (
          <CreateKeyForm
            apps={keyEligibleApps(apps.state.value)}
            api={api}
            onCreated={onCreated}
          />
        ) : null}
      </Panel>
    </div>
  );
}

function UsageNote() {
  return (
    <div className="usage-note">
      <h3>Using a key from a coding agent or script</h3>
      <p>
        Send the key as a bearer token to the product&apos;s normal URL, the
        same address you open in the browser:
      </p>
      <pre>
        <code>Authorization: Bearer ahara_…</code>
      </pre>
      <p>
        The Ahara edge swaps the key for a short-lived token before the request
        reaches the product. There is nothing else to configure: no token
        exchange, no client ID and no separate API host.
      </p>
    </div>
  );
}
