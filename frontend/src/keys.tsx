import { KeyRound, Plus } from "lucide-react";
import { PageHeading } from "./frame";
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
    <>
      <PageHeading title="API keys">
        Give a script or coding agent access to selected apps.
      </PageHeading>
      <div className="stack">
        {created ? (
          <CreatedKeyNotice created={created} onDismiss={dismissCreated} />
        ) : null}
        <Panel title="Your keys" icon={KeyRound} description={null}>
          {keys.state.status === "loading" ? (
            <LoadingNotice label="Loading keys" />
          ) : null}
          {keys.state.status === "error" ? (
            <ErrorNotice message={keys.state.message} />
          ) : null}
          {keys.state.status === "ready" ? (
            <KeyList
              keys={keys.state.value}
              api={api}
              onChanged={keys.reload}
            />
          ) : null}
          <UsageNote />
        </Panel>
        <Panel
          title="Create a key"
          icon={Plus}
          description="Choose the apps this key can use and when it expires."
        >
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
    </>
  );
}

function UsageNote() {
  return (
    <details className="usage-note">
      <summary>How to use a key</summary>
      <p>
        Send this header with requests to the app’s API or connector endpoint.
        Replace the example with your key.
      </p>
      <pre>
        <code>Authorization: Bearer ahara_…</code>
      </pre>
      <p>
        Keep the key private. Revoke it here if you stop using it or share it by
        accident.
      </p>
    </details>
  );
}
