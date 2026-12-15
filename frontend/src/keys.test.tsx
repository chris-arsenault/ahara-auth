import "@testing-library/jest-dom/vitest";
import { cleanup, render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";
import { fakeAccountApi } from "./accountApi.testSupport";
import { ApiClientError } from "./apiCore";
import { KeysView } from "./keys";
import type { ApiKey, CreatedApiKey } from "./types";

afterEach(() => cleanup());

const FULL_KEY = "ahara_k123_s3cretvalue";

function storedKey(): ApiKey {
  return {
    id: "k123",
    name: "laptop agent",
    apps: ["svap"],
    scopes: [],
    createdAt: 1_800_000_000,
    expiresAt: 1_800_000_000 + 90 * 86_400,
    revokedAt: null,
    lastUsedAt: null,
  };
}

function createdKey(): CreatedApiKey {
  return { ...storedKey(), key: FULL_KEY };
}

describe("KeysView create flow", () => {
  it("creates a key and shows the full key only once", async () => {
    const user = userEvent.setup();
    const stored: ApiKey[] = [];
    const api = fakeAccountApi({
      listKeys: vi.fn(async () => [...stored]),
      createKey: vi.fn(async () => {
        stored.push(storedKey());
        return createdKey();
      }),
    });
    render(<KeysView api={api} />);

    expect(
      await screen.findByText("You have no API keys."),
    ).toBeInTheDocument();
    await user.click(screen.getByText("How to use a key"));
    expect(
      screen.getByText(/Authorization: Bearer ahara_/),
    ).toBeInTheDocument();

    // Only granted apps with a URL are offered.
    expect(await screen.findByLabelText("SVAP")).toBeInTheDocument();
    expect(screen.queryByLabelText("Canonry")).not.toBeInTheDocument();
    expect(screen.queryByLabelText("Notes")).not.toBeInTheDocument();
    expect(screen.getByLabelText("Expires after")).toHaveValue("90");

    await user.type(screen.getByLabelText("Name"), "laptop agent");
    await user.click(screen.getByLabelText("SVAP"));
    await user.click(screen.getByRole("button", { name: "Create key" }));

    expect(api.createKey).toHaveBeenCalledWith({
      name: "laptop agent",
      apps: ["svap"],
      expiresInDays: 90,
    });
    const notice = await screen.findByRole("region", { name: "New API key" });
    expect(within(notice).getByTestId("created-key")).toHaveTextContent(
      FULL_KEY,
    );
    expect(
      within(notice).getByText(/cannot be shown again/),
    ).toBeInTheDocument();
    expect(within(notice).getByRole("button", { name: "Copy" })).toBeEnabled();

    // The list shows the stored record, never the secret.
    const list = screen.getByRole("region", { name: "Your keys" });
    expect(await within(list).findByText("laptop agent")).toBeInTheDocument();
    expect(within(list).queryByText(FULL_KEY)).not.toBeInTheDocument();
    expect(screen.getAllByText(FULL_KEY)).toHaveLength(1);

    await user.click(screen.getByRole("button", { name: "I have saved it" }));
    expect(screen.queryByText(FULL_KEY)).not.toBeInTheDocument();
    expect(
      screen.queryByRole("region", { name: "New API key" }),
    ).not.toBeInTheDocument();
  });
});

describe("KeysView errors and revocation", () => {
  it("sends comma-separated scopes and shows the API's 400 message", async () => {
    const user = userEvent.setup();
    const api = fakeAccountApi({
      createKey: vi.fn(async () => {
        throw new ApiClientError(
          400,
          "bad_request",
          "scope write is not offered by the chosen apps",
        );
      }),
    });
    render(<KeysView api={api} />);

    await user.type(await screen.findByLabelText("Name"), "ci");
    await user.click(screen.getByLabelText("SVAP"));
    await user.selectOptions(screen.getByLabelText("Expires after"), "7");
    await user.type(
      screen.getByLabelText("Scopes (optional, comma-separated)"),
      "read, write",
    );
    await user.click(screen.getByRole("button", { name: "Create key" }));

    expect(api.createKey).toHaveBeenCalledWith({
      name: "ci",
      apps: ["svap"],
      expiresInDays: 7,
      scopes: ["read", "write"],
    });
    expect(await screen.findByRole("alert")).toHaveTextContent(
      "scope write is not offered by the chosen apps",
    );
  });

  it("revokes an active key only after confirmation", async () => {
    const user = userEvent.setup();
    const api = fakeAccountApi({
      listKeys: vi.fn(async () => [
        { ...storedKey(), expiresAt: Math.floor(Date.now() / 1000) + 3600 },
      ]),
    });
    render(<KeysView api={api} />);

    await user.click(
      await screen.findByRole("button", { name: "Revoke laptop agent" }),
    );
    expect(api.revokeKey).not.toHaveBeenCalled();
    await user.click(
      screen.getByRole("button", { name: "Confirm revoke laptop agent" }),
    );
    expect(api.revokeKey).toHaveBeenCalledWith("k123");
  });
});
