import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import "./index.css";
import "./views.css";
import { AccountApiClient } from "./accountApi";
import { defaultFetch } from "./apiCore";
import { App } from "./App";
import { CognitoUserClient } from "./cognitoUser";
import { config } from "./config";
import { browserSession } from "./session";

const session = browserSession(config);

const api = new AccountApiClient({
  baseUrl: config.apiBaseUrl,
  getAccessToken: (request) => session.getAccessToken(request),
  onUnauthorized: () => session.handleUnauthorized(),
  fetchImpl: defaultFetch,
});

const cognito = new CognitoUserClient({
  region: config.cognitoRegion,
  getAccessToken: () => session.getAccessToken(),
  fetchImpl: defaultFetch,
});

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <App
      session={session}
      api={api}
      cognito={cognito}
      initialPath={window.location.pathname}
      initialSearch={window.location.search}
    />
  </StrictMode>,
);
