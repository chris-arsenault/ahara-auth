import "@testing-library/jest-dom/vitest";
import { cleanup, render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, expect, it, vi } from "vitest";
import { AccountApp } from "./account";
import { fakeAccountApi, fakeCognitoUser } from "./accountApi.testSupport";
import { ApiClientError } from "./apiCore";
import type { CognitoUserApi } from "./cognitoUser";

afterEach(cleanup);

function openAccount(cognito: CognitoUserApi) {
  render(
    <AccountApp
      api={fakeAccountApi()}
      cognito={cognito}
      onSignOut={vi.fn()}
      onAddPasskey={vi.fn()}
      passkeyResult="idle"
    />,
  );
  return userEvent.setup();
}

it("loads email setup only in Security and accepts a code with a leading zero", async () => {
  let verified = false;
  const address = "dana@example.org";
  const api = fakeCognitoUser({
    getEmail: vi.fn(async () => ({
      address: verified ? address : "",
      verified,
    })),
    verifyEmail: vi.fn(async () => {
      verified = true;
    }),
  });
  const user = openAccount(api);
  expect(await screen.findByText("Your apps")).toBeInTheDocument();
  expect(api.getEmail).not.toHaveBeenCalled();
  expect(
    screen.queryByText("Sign-in and password recovery"),
  ).not.toBeInTheDocument();
  await user.click(screen.getByRole("button", { name: "Security" }));
  await user.type(
    await screen.findByRole("textbox", { name: "Email address" }),
    address,
  );
  await user.click(screen.getByText("Send verification code"));
  expect(api.addEmail).toHaveBeenCalledWith(address);
  expect(api.resendEmailCode).not.toHaveBeenCalled();
  await user.type(
    await screen.findByLabelText("Email verification code"),
    "012345",
  );
  await user.click(screen.getByText("Verify email"));
  expect(api.verifyEmail).toHaveBeenCalledWith("012345");
  expect(
    await screen.findByText(/Verified email · dana@example.org/),
  ).toBeInTheDocument();
  expect(screen.queryByText("Resend code")).not.toBeInTheDocument();
  await user.click(screen.getByRole("button", { name: "Apps" }));
  expect(screen.queryByText(/Verified email/)).not.toBeInTheDocument();
});

it("resumes an unverified address, allows resending a code and correcting an address", async () => {
  const api = fakeCognitoUser({
    getEmail: async () => ({ address: "typo@example.org", verified: false }),
    verifyEmail: async () => {
      throw new ApiClientError(400, "ExpiredCodeException", "expired");
    },
  });
  const user = openAccount(api);
  await user.click(await screen.findByRole("button", { name: "Security" }));
  const code = await screen.findByLabelText("Email verification code");
  expect(api.addEmail).not.toHaveBeenCalled();
  expect(api.resendEmailCode).not.toHaveBeenCalled();
  await user.type(code, "123456");
  await user.click(screen.getByText("Verify email"));
  expect(await screen.findByRole("alert")).toHaveTextContent(
    "request a new one",
  );
  await user.click(screen.getByText("Resend code"));
  expect(api.resendEmailCode).toHaveBeenCalledOnce();
  expect(code).toHaveValue("");
  await user.click(screen.getByText("Correct address"));
  const address = screen.getByRole("textbox", { name: "Email address" });
  await user.clear(address);
  await user.type(address, "correct@example.org");
  await user.click(screen.getByText("Send verification code"));
  expect(api.addEmail).toHaveBeenCalledWith("correct@example.org");
  expect(
    await screen.findByText(/Code sent to correct@example.org/),
  ).toBeInTheDocument();
});

it("leaves a verified address alone and displays it in Security", async () => {
  const api = fakeCognitoUser();
  const user = openAccount(api);
  await user.click(await screen.findByRole("button", { name: "Security" }));
  expect(
    await screen.findByText(/Verified email · dana@example.org/),
  ).toBeInTheDocument();
  expect(screen.queryByText("Send verification code")).not.toBeInTheDocument();
  expect(api.addEmail).not.toHaveBeenCalled();
  expect(api.resendEmailCode).not.toHaveBeenCalled();
});
