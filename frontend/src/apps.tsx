import {
  ArrowUpRight,
  BookOpen,
  Check,
  ChefHat,
  LayoutGrid,
  Map as MapIcon,
  PanelsTopLeft,
  Bookmark,
  Truck,
  Workflow,
  type LucideIcon,
} from "lucide-react";
import type { AccountApi } from "./accountApi";
import { PageHeading } from "./frame";
import { useAsyncAction, useAsyncData } from "./hooks";
import type { AppEntry } from "./types";
import { ErrorNotice, LoadingNotice } from "./ui";

export type AppsApi = Pick<AccountApi, "listApps" | "addApp" | "removeApp">;

// The API's url is the token audience, which can be an API or relay host.
// These browser destinations are only used for apps returned by listApps.
type Product = { url: string; icon: LucideIcon; description: string };
const products = new Map<string, Product>([
  [
    "arconis",
    {
      url: "https://arconis.ahara.io/",
      icon: Workflow,
      description: "Diagram ideas and collaborate on a shared canvas.",
    },
  ],
  [
    "pathiel",
    {
      url: "https://pathiel.ahara.io/",
      icon: BookOpen,
      description: "Study at your own pace with courses and quizzes.",
    },
  ],
  [
    "rolling-local",
    {
      url: "https://rolling-local.ahara.io/",
      icon: Truck,
      description: "Find local food trucks and browse their menus.",
    },
  ],
  [
    "vellum-and-vector",
    {
      url: "https://maps.ahara.io/",
      icon: MapIcon,
      description: "Create fictional worlds and draw detailed maps.",
    },
  ],
  [
    "tastebase",
    {
      url: "https://tastebase.ahara.io/",
      icon: ChefHat,
      description: "Keep tasting notes and organize your recipes.",
    },
  ],
  [
    "linkdrop-app",
    {
      url: "https://linkdrop.ahara.io/",
      icon: Bookmark,
      description: "Save links and videos to a searchable library.",
    },
  ],
  [
    "sulion",
    {
      url: "https://sulion.services.ahara.io/",
      icon: PanelsTopLeft,
      description: "Manage coding sessions and review agent work.",
    },
  ],
]);

export function AppsView({ api }: { api: AppsApi }) {
  const { state, reload } = useAsyncData(api.listApps);
  const action = useAsyncAction();

  async function change(app: AppEntry) {
    const ok = await action.run(
      () => (app.granted ? api.removeApp(app.key) : api.addApp(app.key)),
      `Unable to ${app.granted ? "remove" : "add"} ${app.name}`,
    );
    if (ok) reload();
  }

  return (
    <>
      <PageHeading title="Your apps">
        Sign in to these apps with your Ahara account.
      </PageHeading>
      <ErrorNotice message={action.error} />
      {state.status === "loading" && <LoadingNotice label="Loading apps" />}
      {state.status === "error" && (
        <div className="stack">
          <ErrorNotice message={state.message} />
          <div>
            <button type="button" className="button" onClick={reload}>
              Try again
            </button>
          </div>
        </div>
      )}
      {state.status === "ready" && (
        <AppList apps={state.value} busy={action.busy} onChange={change} />
      )}
    </>
  );
}

function AppList({
  apps,
  busy,
  onChange,
}: {
  apps: AppEntry[];
  busy: boolean;
  onChange: (app: AppEntry) => void;
}) {
  if (!apps.length) {
    return <p className="empty">No apps are available to this account yet.</p>;
  }
  return (
    <section className="panel app-directory" aria-label="App access">
      <div className="app-row app-columns" aria-hidden="true">
        <span>Application</span>
        <span>Access</span>
        <span>Actions</span>
      </div>
      <ul className="item-list">
        {apps.map((app) => (
          <AppRow key={app.key} app={app} busy={busy} onChange={onChange} />
        ))}
      </ul>
    </section>
  );
}

type AppRowProps = {
  app: AppEntry;
  busy: boolean;
  onChange: (app: AppEntry) => void;
};

function AppRow({ app, busy, onChange }: AppRowProps) {
  const product = products.get(app.key);
  const Icon = product?.icon ?? LayoutGrid;
  const status = app.policy === "open" ? "Included" : "Granted";
  return (
    <li className="app-row">
      <div className="app-info">
        <span className="app-icon" data-app={app.key}>
          <Icon aria-hidden="true" size={24} />
        </span>
        <div className="item-main">
          <strong>{app.name}</strong>
          {product && <span className="item-meta">{product.description}</span>}
        </div>
      </div>
      <span className={app.granted ? "access granted" : "access"}>
        {app.granted && <Check aria-hidden="true" size={15} />}
        {app.granted ? status : "Not added"}
      </span>
      <AppActions app={app} busy={busy} onChange={onChange} />
    </li>
  );
}

function AppActions({ app, busy, onChange }: AppRowProps) {
  const action = app.granted ? "Remove" : "Add";
  const url = products.get(app.key)?.url ?? app.url;
  return (
    <div className="app-actions">
      {app.selfServe && (
        <button
          className={app.granted ? "button button-quiet" : "button"}
          type="button"
          disabled={busy}
          aria-label={`${action} ${app.name}`}
          onClick={() => onChange(app)}
        >
          {action}
        </button>
      )}
      {app.granted && url && (
        <a
          className="button button-quiet app-link"
          aria-label={`Open ${app.name}`}
          href={url}
        >
          Open <ArrowUpRight aria-hidden="true" size={17} />
        </a>
      )}
    </div>
  );
}
