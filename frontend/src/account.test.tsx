import "@testing-library/jest-dom/vitest";
import { act, cleanup, render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { StrictMode } from "react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { AccountApp } from "./account";
import { App } from "./App";
import type { AppSession } from "./App";
import {
  fakeAccountApi,
  fakeMfaApi,
  regularMe,
} from "./accountApi.testSupport";

afterEach(() => cleanup());

function passkeyCallbackSession(
  flow: "add-passkey" | "passkey-return",
): AppSession {
  return {
    hasTokens: () => true,
    signIn: vi.fn(async () => undefined),
    signOut: vi.fn(),
    addPasskey: vi.fn(async () => undefined),
    completeSignIn: vi.fn(async () => flow),
  };
}

it("stays on the callback while the browser leaves for passkey registration", async () => {
  const session = passkeyCallbackSession("add-passkey");
  const mfa = fakeMfaApi();
  render(
    <App
      session={session}
      api={fakeAccountApi()}
      mfa={mfa}
      initialPath="/callback"
      initialSearch="?code=code&state=state"
    />,
  );

  await act(async () => {});
  expect(screen.getByText("Signing you in…")).toBeInTheDocument();
  expect(mfa.finishPasskeySetup).not.toHaveBeenCalled();
});

it("returns from hosted passkey enrollment to Security and finishes setup once", async () => {
  const session = passkeyCallbackSession("passkey-return");
  const mfa = fakeMfaApi();
  render(
    <StrictMode>
      <App
        session={session}
        api={fakeAccountApi()}
        mfa={mfa}
        initialPath="/callback"
        initialSearch=""
      />
    </StrictMode>,
  );

  expect(
    await screen.findByText("Passkey sign-in is ready."),
  ).toBeInTheDocument();
  expect(mfa.finishPasskeySetup).toHaveBeenCalledTimes(1);
  expect(screen.getByRole("button", { name: "Security" })).toHaveAttribute(
    "aria-current",
    "page",
  );
  await userEvent.click(screen.getByRole("button", { name: "Add passkey" }));
  expect(session.addPasskey).toHaveBeenCalledTimes(1);
});

describe("AccountApp MFA gating", () => {
  it("shows only MFA setup when MFA is required but not enrolled", async () => {
    const api = fakeAccountApi({
      getMe: vi.fn(async () => ({
        ...regularMe,
        mfaRequired: true,
        mfaEnrolled: false,
      })),
    });
    render(
      <AccountApp
        api={api}
        mfa={fakeMfaApi()}
        onSignOut={vi.fn()}
        onAddPasskey={vi.fn()}
        passkeyResult="idle"
      />,
    );

    expect(
      await screen.findByText(/has access to internal Ahara apps/),
    ).toBeInTheDocument();
    expect(
      screen.queryByRole("navigation", { name: "Account sections" }),
    ).not.toBeInTheDocument();
    expect(api.listApps).not.toHaveBeenCalled();
    expect(api.listKeys).not.toHaveBeenCalled();
  });

  it("opens the account after enrollment completes", async () => {
    const user = userEvent.setup();
    let enrolled = false;
    const api = fakeAccountApi({
      getMe: vi.fn(async () => ({
        ...regularMe,
        mfaRequired: true,
        mfaEnrolled: enrolled,
      })),
    });
    const mfa = fakeMfaApi({
      preferSoftwareToken: vi.fn(async () => {
        enrolled = true;
      }),
    });
    render(
      <AccountApp
        api={api}
        mfa={mfa}
        onSignOut={vi.fn()}
        onAddPasskey={vi.fn()}
        passkeyResult="idle"
      />,
    );

    await user.click(
      await screen.findByRole("button", { name: "Set up authenticator app" }),
    );
    expect(
      await screen.findByRole("img", { name: "Authenticator setup QR code" }),
    ).toBeInTheDocument();
    expect(screen.getByText("JBSWY3DPEHPK3PXP")).toBeInTheDocument();
    await user.type(screen.getByLabelText("Code from the app"), "123456");
    await user.click(
      screen.getByRole("button", { name: "Verify and turn on" }),
    );

    expect(mfa.verifySoftwareToken).toHaveBeenCalledWith(
      "123456",
      "Authenticator app",
    );
    expect(mfa.preferSoftwareToken).toHaveBeenCalled();
    expect(
      await screen.findByRole("navigation", { name: "Account sections" }),
    ).toBeInTheDocument();
  });
});

describe("AccountApp sections", () => {
  it("switches to MFA setup when the API answers mfa_required", async () => {
    const api = fakeAccountApi();
    render(
      <AccountApp
        api={api}
        mfa={fakeMfaApi()}
        onSignOut={vi.fn()}
        onAddPasskey={vi.fn()}
        passkeyResult="idle"
      />,
    );

    expect(
      await screen.findByRole("navigation", { name: "Account sections" }),
    ).toBeInTheDocument();
    act(() => api.emit("mfa_required"));

    expect(
      await screen.findByText(/has access to internal Ahara apps/),
    ).toBeInTheDocument();
    expect(
      screen.queryByRole("navigation", { name: "Account sections" }),
    ).not.toBeInTheDocument();
  });

  it("shows the Accounts section to operators only", async () => {
    const user = userEvent.setup();
    const api = fakeAccountApi();
    render(
      <AccountApp
        api={api}
        mfa={fakeMfaApi()}
        onSignOut={vi.fn()}
        onAddPasskey={vi.fn()}
        passkeyResult="idle"
      />,
    );
    await screen.findByRole("navigation", { name: "Account sections" });
    expect(
      screen.queryByRole("button", { name: "Accounts" }),
    ).not.toBeInTheDocument();
    cleanup();

    const operatorApi = fakeAccountApi({
      getMe: vi.fn(async () => ({
        ...regularMe,
        operator: true,
        mfaRequired: true,
        mfaEnrolled: true,
      })),
    });
    render(
      <AccountApp
        api={operatorApi}
        mfa={fakeMfaApi()}
        onSignOut={vi.fn()}
        onAddPasskey={vi.fn()}
        passkeyResult="idle"
      />,
    );
    await user.click(await screen.findByRole("button", { name: "Accounts" }));
    expect(operatorApi.listUsers).toHaveBeenCalled();
  });
});
