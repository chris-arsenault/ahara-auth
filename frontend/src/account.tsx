import { LogOut } from "lucide-react";
import { useEffect, useState, type ReactNode } from "react";
import { mfaSetupRequired, type AccountApi } from "./accountApi";
import { AppAuthorizationsView } from "./appAuthorizations";
import { AppsView } from "./apps";
import type { CognitoUserApi } from "./cognitoUser";
import { EmailSetup } from "./emailSetup";
import { useAsyncData } from "./hooks";
import { KeysView } from "./keys";
import { MfaSetupView } from "./mfaSetup";
import { PasskeySetup, type PasskeySetupResult } from "./passkeySetup";
import type { Me } from "./types";
import { ErrorNotice, LoadingNotice, Panel } from "./ui";

type Tab = "apps" | "keys" | "security" | "accounts";

const tabLabels: Record<Tab, string> = {
  apps: "Apps",
  keys: "API keys",
  security: "Security",
  accounts: "Accounts",
};

export function AccountApp({
  api,
  cognito,
  onSignOut,
  onAddPasskey,
  passkeyResult,
}: {
  api: AccountApi;
  cognito: CognitoUserApi;
  onSignOut: () => void;
  onAddPasskey: () => Promise<void>;
  passkeyResult: PasskeySetupResult;
}) {
  const { state, reload } = useAsyncData(api.getMe);
  const [mfaForced, setMfaForced] = useState(false);

  useEffect(
    () =>
      api.subscribe((event) => {
        if (event === "mfa_required") {
          setMfaForced(true);
        }
      }),
    [api],
  );

  function onEnrolled() {
    setMfaForced(false);
    reload();
  }

  const username = state.status === "ready" ? state.value.username : "";
  return (
    <div className="app-shell">
      <header className="topbar">
        <span className="brand">Ahara Account</span>
        <span className="topbar-user">{username}</span>
        <button
          className="button button-quiet"
          type="button"
          onClick={onSignOut}
        >
          <LogOut aria-hidden="true" size={16} />
          Sign out
        </button>
      </header>
      <main className="content">
        {state.status === "loading" ? (
          <LoadingNotice label="Loading your account" />
        ) : null}
        {state.status === "error" ? (
          <ErrorNotice message={state.message} />
        ) : null}
        {state.status === "ready" ? (
          <AccountContent
            me={state.value}
            gated={mfaForced || mfaSetupRequired(state.value)}
            api={api}
            cognito={cognito}
            onEnrolled={onEnrolled}
            onAddPasskey={onAddPasskey}
            passkeyResult={passkeyResult}
          />
        ) : null}
      </main>
    </div>
  );
}

type AccountContentProps = {
  me: Me;
  gated: boolean;
  api: AccountApi;
  cognito: CognitoUserApi;
  onEnrolled: () => void;
  onAddPasskey: () => Promise<void>;
  passkeyResult: PasskeySetupResult;
};

function AccountContent({
  me,
  gated,
  api,
  cognito,
  onEnrolled,
  onAddPasskey,
  passkeyResult,
}: AccountContentProps) {
  const initialTab = passkeyResult === "idle" ? "apps" : "security";
  const [tab, setTab] = useState<Tab>(initialTab);

  if (gated) {
    return (
      <Panel
        title="Set up multi-factor authentication"
        description="Your account has access to internal Ahara apps, so it must use an authenticator app. Set one up to continue; the rest of your account opens once it is done."
        actions={null}
      >
        <MfaSetupView
          mfa={cognito}
          username={me.username}
          enrolled={false}
          onEnrolled={onEnrolled}
        />
      </Panel>
    );
  }

  const tabs: Tab[] = me.operator
    ? ["apps", "keys", "security", "accounts"]
    : ["apps", "keys", "security"];
  let view: ReactNode;
  if (tab === "apps") {
    view = <AppsView api={api} />;
  } else if (tab === "keys") {
    view = <KeysView api={api} />;
  } else if (tab === "security") {
    view = (
      <AccountSecurity
        me={me}
        cognito={cognito}
        onEnrolled={onEnrolled}
        onAddPasskey={onAddPasskey}
        passkeyResult={passkeyResult}
      />
    );
  } else {
    view = <AppAuthorizationsView apiClient={api} />;
  }

  return (
    <>
      <nav className="tabs" aria-label="Account sections">
        {tabs.map((name) => (
          <button
            key={name}
            type="button"
            className={name === tab ? "tab tab-active" : "tab"}
            aria-current={name === tab ? "page" : undefined}
            onClick={() => setTab(name)}
          >
            {tabLabels[name]}
          </button>
        ))}
      </nav>
      <div className="stack">
        {tab === "apps" || tab === "security" ? (
          <EmailSetup api={cognito} showVerified={tab === "security"} />
        ) : null}
        {view}
      </div>
    </>
  );
}

function AccountSecurity({
  me,
  cognito,
  onEnrolled,
  onAddPasskey,
  passkeyResult,
}: {
  me: Me;
  cognito: CognitoUserApi;
  onEnrolled: () => void;
  onAddPasskey: () => Promise<void>;
  passkeyResult: PasskeySetupResult;
}) {
  return (
    <div className="stack">
      <PasskeySetup
        onAddPasskey={onAddPasskey}
        finishSetup={cognito.finishPasskeySetup}
        initialResult={passkeyResult}
      />
      <Panel title="Authenticator app" description={null} actions={null}>
        <MfaSetupView
          mfa={cognito}
          username={me.username}
          enrolled={me.mfaEnrolled}
          onEnrolled={onEnrolled}
        />
      </Panel>
    </div>
  );
}
