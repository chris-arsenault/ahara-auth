import {
  LayoutGrid,
  KeyRound,
  ShieldCheck,
  UsersRound,
  Smartphone,
} from "lucide-react";
import { useEffect, useState } from "react";
import { mfaSetupRequired, type AccountApi } from "./accountApi";
import { AppAuthorizationsView } from "./appAuthorizations";
import { AppsView } from "./apps";
import type { CognitoUserApi } from "./cognitoUser";
import { EmailSetup } from "./emailSetup";
import { AccountFrame, PageHeading } from "./frame";
import { useAsyncData } from "./hooks";
import { KeysView } from "./keys";
import { MfaSetupView } from "./mfaSetup";
import { PasskeySetup, type PasskeySetupResult } from "./passkeySetup";
import type { Me } from "./types";
import { ErrorNotice, LoadingNotice, Panel } from "./ui";

type Tab = "apps" | "keys" | "security" | "accounts";

const sections = {
  apps: { label: "Apps", icon: LayoutGrid },
  keys: { label: "API keys", icon: KeyRound },
  security: { label: "Security", icon: ShieldCheck },
  accounts: { label: "Accounts", icon: UsersRound },
};

function AccountNav({
  tab,
  operator,
  select,
}: {
  tab: Tab;
  operator: boolean;
  select: (tab: Tab) => void;
}) {
  const tabs: Tab[] = operator
    ? ["apps", "keys", "security", "accounts"]
    : ["apps", "keys", "security"];
  return (
    <nav className="tabs" aria-label="Account sections">
      {tabs.map((name) => {
        const { icon: Icon, label } = sections[name];
        return (
          <button
            key={name}
            type="button"
            className="tab"
            aria-current={name === tab ? "page" : undefined}
            onClick={() => select(name)}
          >
            <Icon aria-hidden="true" size={18} />
            {label}
          </button>
        );
      })}
    </nav>
  );
}

function enrollmentRequired(me: Me | null, forced: boolean) {
  return me !== null && (forced || mfaSetupRequired(me));
}

function profileLabel(me: Me | null): string {
  if (!me) {
    return "";
  }
  return me.displayName ?? me.email ?? me.username;
}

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

  const [tab, setTab] = useState<Tab>(
    passkeyResult === "idle" ? "apps" : "security",
  );
  const me = state.status === "ready" ? state.value : null;
  const gated = enrollmentRequired(me, mfaForced);
  return (
    <AccountFrame
      username={profileLabel(me)}
      onSignOut={onSignOut}
      navigation={
        me &&
        !gated && (
          <AccountNav tab={tab} operator={me.operator} select={setTab} />
        )
      }
    >
      {state.status === "error" && (
        <div className="centered">
          <h1>Couldn’t load your account</h1>
          <ErrorNotice message={state.message} />
          <button type="button" className="button" onClick={reload}>
            Try again
          </button>
        </div>
      )}
      {state.status === "loading" && (
        <LoadingNotice label="Loading your account" />
      )}
      {me && (
        <AccountContent
          tab={tab}
          me={me}
          gated={gated}
          api={api}
          cognito={cognito}
          onEnrolled={onEnrolled}
          onAddPasskey={onAddPasskey}
          passkeyResult={passkeyResult}
        />
      )}
    </AccountFrame>
  );
}

type AccountContentProps = {
  tab: Tab;
  me: Me;
  gated: boolean;
  api: AccountApi;
  cognito: CognitoUserApi;
  onEnrolled: () => void;
  onAddPasskey: () => Promise<void>;
  passkeyResult: PasskeySetupResult;
};

function AccountContent({
  tab,
  me,
  gated,
  api,
  cognito,
  onEnrolled,
  onAddPasskey,
  passkeyResult,
}: AccountContentProps) {
  if (gated) {
    return (
      <>
        <PageHeading title="Protect your account">
          Your account has access to internal Ahara apps. Set up an
          authenticator app to continue.
        </PageHeading>
        <Panel
          title="Multi-factor authentication"
          icon={Smartphone}
          description={null}
        >
          <MfaSetupView
            mfa={cognito}
            username={me.email ?? me.username}
            enrolled={false}
            onEnrolled={onEnrolled}
          />
        </Panel>
      </>
    );
  }

  if (tab === "apps") return <AppsView api={api} />;
  if (tab === "keys") return <KeysView api={api} />;
  if (tab === "accounts" && me.operator)
    return (
      <AppAuthorizationsView apiClient={api} ownerUsername={me.username} />
    );
  return (
    <SecuritySection
      me={me}
      cognito={cognito}
      onEnrolled={onEnrolled}
      onAddPasskey={onAddPasskey}
      passkeyResult={passkeyResult}
    />
  );
}

function SecuritySection({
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
    <>
      <PageHeading title="Security">
        Choose how you sign in and recover access to your account.
      </PageHeading>
      <div className="stack security">
        {me.federated ? (
          <Panel
            title="External sign-in"
            icon={ShieldCheck}
            description="Your account signs in with an external provider (such as Google or GitHub)."
          >
            <p className="muted">
              Password, passkey, and multi-factor authentication settings are
              managed by that provider.
            </p>
          </Panel>
        ) : (
          <>
            <EmailSetup api={cognito} />
            <PasskeySetup
              onAddPasskey={onAddPasskey}
              finishSetup={cognito.finishPasskeySetup}
              listPasskeys={cognito.listPasskeys}
              deletePasskey={cognito.deletePasskey}
              initialResult={passkeyResult}
            />
            <Panel
              title="Authenticator app"
              icon={Smartphone}
              description={null}
            >
              <MfaSetupView
                mfa={cognito}
                username={me.email ?? me.username}
                enrolled={me.mfaEnrolled}
                onEnrolled={onEnrolled}
              />
            </Panel>
          </>
        )}
      </div>
    </>
  );
}
