import { useCallback, useEffect, useRef, useState } from "react";
import { AccountApp } from "./account";
import type { AccountApi } from "./accountApi";
import { errorMessage } from "./apiCore";
import type { CognitoUserApi } from "./cognitoUser";
import { AccountFrame } from "./frame";
import type { PasskeySetupResult } from "./passkeySetup";
import type { Session } from "./session";

export type AppSession = Pick<
  Session,
  "hasTokens" | "signIn" | "addPasskey" | "completeSignIn" | "signOut"
>;

export function App({
  session,
  api,
  cognito,
  initialPath,
  initialSearch,
}: {
  session: AppSession;
  api: AccountApi;
  cognito: CognitoUserApi;
  initialPath: string;
  initialSearch: string;
}) {
  const [path, setPath] = useState(initialPath);
  const [passkeyResult, setPasskeyResult] =
    useState<PasskeySetupResult>("idle");
  const onSignedIn = useCallback((result: PasskeySetupResult) => {
    setPasskeyResult(result);
    window.history.replaceState(null, "", "/");
    setPath("/");
  }, []);
  const onSignOut = useCallback(() => session.signOut(), [session]);
  const onAddPasskey = useCallback(() => session.addPasskey(), [session]);

  if (path === "/callback") {
    return (
      <AccountFrame username="" onSignOut={null} navigation={null}>
        <CallbackScreen
          session={session}
          search={initialSearch}
          finishPasskeySetup={cognito.finishPasskeySetup}
          onSignedIn={onSignedIn}
        />
      </AccountFrame>
    );
  }
  if (!session.hasTokens()) {
    return (
      <AccountFrame username="" onSignOut={null} navigation={null}>
        <SignInRedirect session={session} />
      </AccountFrame>
    );
  }
  return (
    <AccountApp
      api={api}
      cognito={cognito}
      onSignOut={onSignOut}
      onAddPasskey={onAddPasskey}
      passkeyResult={passkeyResult}
    />
  );
}

function SignInRedirect({ session }: { session: AppSession }) {
  const [failure, setFailure] = useState<string | null>(null);
  useEffect(() => {
    session
      .signIn()
      .catch((caught: unknown) =>
        setFailure(errorMessage(caught, "Unable to start sign-in")),
      );
  }, [session]);
  if (failure) {
    return (
      <div className="centered">
        <h1>Couldn’t start sign-in</h1>
        <p className="notice notice-error" role="alert">
          {failure}
        </p>
        <a className="button" href="/">
          Try again
        </a>
      </div>
    );
  }
  return <CenteredMessage text="Redirecting to sign in…" />;
}

function CallbackScreen({
  session,
  search,
  finishPasskeySetup,
  onSignedIn,
}: {
  session: AppSession;
  search: string;
  finishPasskeySetup: CognitoUserApi["finishPasskeySetup"];
  onSignedIn: (result: PasskeySetupResult) => void;
}) {
  const [failure, setFailure] = useState<string | null>(null);
  // null: the browser is leaving for passkey registration.
  const completion = useRef<Promise<PasskeySetupResult | null> | null>(null);

  useEffect(() => {
    completion.current ??= session.completeSignIn(search).then(async (flow) => {
      if (flow === "add-passkey") {
        return null;
      }
      if (flow === "passkey-return") {
        try {
          return (await finishPasskeySetup()) ? "ready" : "missing";
        } catch (error) {
          return {
            error: errorMessage(error, "Unable to finish passkey setup"),
          };
        }
      }
      return "idle";
    });
    let active = true;
    completion.current.then(
      (result) => {
        if (active && result !== null) onSignedIn(result);
      },
      (error: unknown) => {
        if (active) setFailure(errorMessage(error, "Sign-in failed"));
      },
    );
    return () => {
      active = false;
    };
  }, [session, search, finishPasskeySetup, onSignedIn]);

  function retry() {
    session
      .signIn()
      .catch((caught: unknown) =>
        setFailure(errorMessage(caught, "Unable to start sign-in")),
      );
  }

  if (!failure) {
    return <CenteredMessage text="Signing you in…" />;
  }
  return (
    <div className="centered">
      <h1>Sign-in did not complete</h1>
      <p className="notice notice-error" role="alert">
        {failure === "access_denied"
          ? "Ahara couldn’t authorize this sign-in. Check that you’re using the right account."
          : failure}
      </p>
      <button className="button" type="button" onClick={retry}>
        Sign in again
      </button>
    </div>
  );
}

function CenteredMessage({ text }: { text: string }) {
  return (
    <div className="centered">
      <p role="status">{text}</p>
    </div>
  );
}
