import { useCallback, useEffect, useState } from "react";
import { AccountApp } from "./account";
import type { AccountApi } from "./accountApi";
import { errorMessage } from "./apiCore";
import type { MfaApi } from "./cognitoMfa";
import type { Session } from "./session";

export type AppSession = Pick<
  Session,
  "hasTokens" | "signIn" | "completeSignIn" | "signOut"
>;

export function App({
  session,
  api,
  mfa,
  initialPath,
  initialSearch,
}: {
  session: AppSession;
  api: AccountApi;
  mfa: MfaApi;
  initialPath: string;
  initialSearch: string;
}) {
  const [path, setPath] = useState(initialPath);
  const onSignedIn = useCallback(() => {
    window.history.replaceState(null, "", "/");
    setPath("/");
  }, []);
  const onSignOut = useCallback(() => session.signOut(), [session]);

  if (path === "/callback") {
    return (
      <CallbackScreen
        session={session}
        search={initialSearch}
        onSignedIn={onSignedIn}
      />
    );
  }
  if (!session.hasTokens()) {
    return <SignInRedirect session={session} />;
  }
  return <AccountApp api={api} mfa={mfa} onSignOut={onSignOut} />;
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
      <main className="centered">
        <p className="notice notice-error" role="alert">
          {failure}
        </p>
      </main>
    );
  }
  return <CenteredMessage text="Redirecting to sign in…" />;
}

function CallbackScreen({
  session,
  search,
  onSignedIn,
}: {
  session: AppSession;
  search: string;
  onSignedIn: () => void;
}) {
  const [failure, setFailure] = useState<string | null>(null);

  useEffect(() => {
    session
      .completeSignIn(search)
      .then(onSignedIn, (caught: unknown) =>
        setFailure(errorMessage(caught, "Sign-in failed")),
      );
  }, [session, search, onSignedIn]);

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
    <main className="centered">
      <h1>Sign-in did not complete</h1>
      <p className="notice notice-error" role="alert">
        {failure}
      </p>
      <button className="button" type="button" onClick={retry}>
        Sign in again
      </button>
    </main>
  );
}

function CenteredMessage({ text }: { text: string }) {
  return (
    <main className="centered">
      <p role="status">{text}</p>
    </main>
  );
}
