import "@testing-library/jest-dom/vitest";
import { cleanup, render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";
import { fakeAccountApi, sampleApps } from "./accountApi.testSupport";
import { AppAuthorizationsView } from "./appAuthorizations";
import type { AccountUser } from "./types";

afterEach(() => cleanup());

const OWNER_UUID = "04482438-6011-709d-chris";

const users: AccountUser[] = [
  {
    username: OWNER_UUID,
    email: "chris@example.test",
    displayName: "Chris",
    apps: { svap: "admin" },
  },
  {
    username: "9999-dana-uuid",
    email: null,
    displayName: "Dana",
    apps: { canonry: "readonly", legacy: "custom" },
  },
];

function renderAdmin() {
  const apiClient = fakeAccountApi({ listUsers: vi.fn(async () => users) });
  render(
    <AppAuthorizationsView apiClient={apiClient} ownerUsername={OWNER_UUID} />,
  );
  return { apiClient, user: userEvent.setup() };
}

/** A throwaway initial credential typed into the form. */
const INITIAL_SECRET = "TemporaryPass123";

describe("AppAuthorizationsView", () => {
  it("renders users by display name and saves a new user's email, roles, and password", async () => {
    const { apiClient, user } = renderAdmin();

    expect(await screen.findByText("Chris")).toBeInTheDocument();
    expect(screen.getByText("chris@example.test")).toBeInTheDocument();
    expect(screen.queryByText(OWNER_UUID)).not.toBeInTheDocument();
    expect(screen.getByText("global override")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Add" }));
    await user.type(screen.getByLabelText("Email"), "operator@example.test");
    await user.type(screen.getByLabelText("Initial password"), INITIAL_SECRET);
    await user.click(screen.getByLabelText("SVAP"));
    await user.selectOptions(
      screen.getByLabelText("Role for SVAP"),
      "readonly",
    );
    await user.click(screen.getByRole("button", { name: "Save" }));

    expect(apiClient.upsertUser).toHaveBeenCalledWith("operator@example.test", {
      apps: { svap: "readonly" },
      email: "operator@example.test",
      password: INITIAL_SECRET,
    });
    expect(apiClient.listUsers).toHaveBeenCalledTimes(2);
  });

  it("edits an existing user without a password field", async () => {
    const { apiClient, user } = renderAdmin();

    await user.click(await screen.findByRole("button", { name: "Edit Dana" }));
    expect(
      screen.queryByLabelText("Initial password"),
    ).not.toBeInTheDocument();
    expect(screen.getByRole("heading", { name: "Edit Dana" })).toHaveFocus();
    // Grants outside the catalog stay editable, with their current role.
    expect(screen.getByLabelText("Role for legacy")).toHaveValue("custom");
    await user.click(screen.getByLabelText("Canonry"));
    await user.type(screen.getByLabelText("Other app key"), "ops-console");
    await user.click(screen.getByRole("button", { name: "Add app" }));
    await user.type(screen.getByLabelText("Email"), "dana@example.test");
    await user.click(screen.getByRole("button", { name: "Save" }));

    expect(apiClient.upsertUser).toHaveBeenCalledWith("9999-dana-uuid", {
      apps: { legacy: "custom", "ops-console": "admin" },
      email: "dana@example.test",
      displayName: "Dana",
    });
  });

  it("deletes after confirmation and protects the owner account", async () => {
    const { apiClient, user } = renderAdmin();

    expect(
      await screen.findByRole("button", { name: "Delete Chris" }),
    ).toBeDisabled();
    await user.click(screen.getByRole("button", { name: "Delete Dana" }));
    expect(apiClient.deleteUser).not.toHaveBeenCalled();
    await user.click(
      screen.getByRole("button", { name: "Confirm delete Dana" }),
    );
    expect(apiClient.deleteUser).toHaveBeenCalledWith("9999-dana-uuid");
  });

  it("shows the API error when saving fails", async () => {
    const user = userEvent.setup();
    const apiClient = fakeAccountApi({
      listUsers: vi.fn(async () => users),
      upsertUser: vi.fn(async () => {
        throw new Error("operator only");
      }),
    });
    render(
      <AppAuthorizationsView
        apiClient={apiClient}
        ownerUsername={OWNER_UUID}
      />,
    );

    await user.click(await screen.findByRole("button", { name: "Add" }));
    await user.type(screen.getByLabelText("Email"), "x@example.test");
    await user.type(screen.getByLabelText("Initial password"), INITIAL_SECRET);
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
    render(
      <AppAuthorizationsView
        apiClient={apiClient}
        ownerUsername={OWNER_UUID}
      />,
    );

    expect(await screen.findByText("Chris")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Add" }));
    expect(screen.getByLabelText("Pathiel")).toBeInTheDocument();
    expect(apiClient.listApps).not.toHaveBeenCalled();
  });
});
