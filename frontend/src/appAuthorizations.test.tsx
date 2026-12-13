import "@testing-library/jest-dom/vitest";
import { cleanup, render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";
import { fakeAccountApi, sampleApps } from "./accountApi.testSupport";
import { AppAuthorizationsView } from "./appAuthorizations";
import type { AccountUser } from "./types";

afterEach(() => cleanup());

const users: AccountUser[] = [
  {
    username: "chris",
    email: "chris@example.test",
    displayName: "Chris",
    apps: { svap: "admin" },
  },
  {
    username: "dana",
    email: null,
    displayName: "Dana",
    apps: { canonry: "readonly", legacy: "custom" },
  },
];

function api() {
  return fakeAccountApi({ listUsers: vi.fn(async () => users) });
}

/** A throwaway initial credential typed into the form. */
const INITIAL_SECRET = "TemporaryPass123";

describe("AppAuthorizationsView", () => {
  it("renders users and saves a new user's app roles and password", async () => {
    const user = userEvent.setup();
    const apiClient = api();
    render(<AppAuthorizationsView apiClient={apiClient} />);

    expect(await screen.findByText("chris")).toBeInTheDocument();
    expect(screen.getByText("global override")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Add" }));
    await user.type(screen.getByLabelText("Username"), "operator");
    await user.type(
      screen.getByLabelText("Initial password (optional)"),
      INITIAL_SECRET,
    );
    await user.click(screen.getByLabelText("SVAP"));
    await user.selectOptions(
      screen.getByLabelText("Role for SVAP"),
      "readonly",
    );
    await user.click(screen.getByRole("button", { name: "Save" }));

    expect(apiClient.upsertUser).toHaveBeenCalledWith("operator", {
      apps: { svap: "readonly" },
      password: INITIAL_SECRET,
    });
    expect(apiClient.listUsers).toHaveBeenCalledTimes(2);
  });

  it("edits an existing user without a password field", async () => {
    const user = userEvent.setup();
    const apiClient = api();
    render(<AppAuthorizationsView apiClient={apiClient} />);

    await user.click(await screen.findByRole("button", { name: "Edit dana" }));
    expect(
      screen.queryByLabelText("Initial password (optional)"),
    ).not.toBeInTheDocument();
    expect(screen.getByLabelText("Username")).toBeDisabled();
    // Grants outside the catalog stay editable, with their current role.
    expect(screen.getByLabelText("Role for legacy")).toHaveValue("custom");
    await user.click(screen.getByLabelText("Canonry"));
    await user.type(screen.getByLabelText("Other app key"), "ops-console");
    await user.click(screen.getByRole("button", { name: "Add app" }));
    await user.type(screen.getByLabelText("Email"), "dana@example.test");
    await user.click(screen.getByRole("button", { name: "Save" }));

    expect(apiClient.upsertUser).toHaveBeenCalledWith("dana", {
      apps: { legacy: "custom", "ops-console": "admin" },
      email: "dana@example.test",
      displayName: "Dana",
    });
  });

  it("deletes after confirmation and protects the break-glass account", async () => {
    const user = userEvent.setup();
    const apiClient = api();
    render(<AppAuthorizationsView apiClient={apiClient} />);

    expect(
      await screen.findByRole("button", { name: "Delete chris" }),
    ).toBeDisabled();
    await user.click(screen.getByRole("button", { name: "Delete dana" }));
    expect(apiClient.deleteUser).not.toHaveBeenCalled();
    await user.click(
      screen.getByRole("button", { name: "Confirm delete dana" }),
    );
    expect(apiClient.deleteUser).toHaveBeenCalledWith("dana");
  });

  it("shows the API error when saving fails", async () => {
    const user = userEvent.setup();
    const apiClient = fakeAccountApi({
      listUsers: vi.fn(async () => users),
      upsertUser: vi.fn(async () => {
        throw new Error("operator only");
      }),
    });
    render(<AppAuthorizationsView apiClient={apiClient} />);

    await user.click(await screen.findByRole("button", { name: "Add" }));
    await user.type(screen.getByLabelText("Username"), "x");
    await user.click(screen.getByRole("button", { name: "Save" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("operator only");
  });
});

describe("AppAuthorizationsView catalog", () => {
  it("offers every registry app, including ones the operator does not hold", async () => {
    const user = userEvent.setup();
    const apiClient = fakeAccountApi({
      listUsers: vi.fn(async () => users),
      listAppCatalog: vi.fn(async () => [
        ...sampleApps,
        {
          key: "pathiel",
          name: "Pathiel",
          url: "https://api.pathiel.ahara.io",
          policy: "granted" as const,
          granted: false,
          selfServe: false,
        },
      ]),
    });
    render(<AppAuthorizationsView apiClient={apiClient} />);

    expect(await screen.findByText("chris")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Add" }));
    expect(screen.getByLabelText("Pathiel")).toBeInTheDocument();
    expect(apiClient.listApps).not.toHaveBeenCalled();
  });
});
