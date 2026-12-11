import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import "./index.css";
import "./views.css";
import { AccountApiClient } from "./accountApi";
import { defaultFetch } from "./apiCore";
import { App } from "./App";
import { CognitoMfaClient } from "./cognitoMfa";
import { config } from "./config";
import { browserSession } from "./session";

const session = browserSession(config);

const api = new AccountApiClient({
  baseUrl: config.apiBaseUrl,
  getAccessToken: (request) => session.getAccessToken(request),
  onUnauthorized: () => session.handleUnauthorized(),
  fetchImpl: defaultFetch,
});

const mfa = new CognitoMfaClient({
  region: config.cognitoRegion,
  getAccessToken: () => session.getAccessToken(),
  fetchImpl: defaultFetch,
});

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <App
      session={session}
      api={api}
      mfa={mfa}
      initialPath={window.location.pathname}
      initialSearch={window.location.search}
    />
  </StrictMode>,
);
