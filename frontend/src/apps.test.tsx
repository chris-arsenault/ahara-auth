import "@testing-library/jest-dom/vitest";
import { cleanup, render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, expect, it, vi } from "vitest";
import { fakeAccountApi, sampleApps } from "./accountApi.testSupport";
import { AppsView } from "./apps";
import type { AppEntry } from "./types";

afterEach(cleanup);

it("opens Arconis in the browser and only lists apps the API returned", async () => {
  const arconis: AppEntry = {
    key: "arconis",
    name: "Arconis",
    url: "https://relay.arconis.ahara.io",
    granted: true,
    policy: "open",
    selfServe: false,
  };
  const api = fakeAccountApi({
    listApps: async () => [arconis, ...sampleApps],
  });
  render(<AppsView api={api} />);
  expect(
    await screen.findByRole("link", { name: "Open Arconis" }),
  ).toHaveAttribute("href", "https://arconis.ahara.io/");
  expect(screen.getByRole("link", { name: "Open SVAP" })).toHaveAttribute(
    "href",
    "https://svap.ahara.io",
  );
  expect(screen.queryByText("Pathiel")).not.toBeInTheDocument();
  expect(
    screen.queryByRole("link", { name: "Open Notes" }),
  ).not.toBeInTheDocument();
});

it("keeps self-service actions and updates the launch link after changes", async () => {
  let granted = false;
  const api = fakeAccountApi({
    listApps: async () =>
      sampleApps.map((app) => (app.selfServe ? { ...app, granted } : app)),
    addApp: vi.fn(async () => {
      granted = true;
    }),
    removeApp: vi.fn(async () => {
      granted = false;
    }),
  });
  const user = userEvent.setup();
  render(<AppsView api={api} />);
  const add = await screen.findByRole("button", { name: "Add Canonry" });
  expect(
    screen.queryByRole("link", { name: "Open Canonry" }),
  ).not.toBeInTheDocument();
  await user.click(add);
  expect(api.addApp).toHaveBeenCalledWith("canonry");
  expect(
    await screen.findByRole("link", { name: "Open Canonry" }),
  ).toHaveAttribute("href", "https://canonry.ahara.io");
  await user.click(screen.getByRole("button", { name: "Remove Canonry" }));
  expect(api.removeApp).toHaveBeenCalledWith("canonry");
  expect(
    await screen.findByRole("button", { name: "Add Canonry" }),
  ).toBeEnabled();
  expect(
    screen.queryByRole("link", { name: "Open Canonry" }),
  ).not.toBeInTheDocument();
});
