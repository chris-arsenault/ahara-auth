import type { AccountApi } from "./accountApi";
import { useAsyncAction } from "./hooks";
import {
  deriveKeyStatus,
  formatEpoch,
  formatLastUsed,
  nowSeconds,
  type KeyStatus,
} from "./keyModel";
import type { ApiKey } from "./types";
import { ConfirmButton, ErrorNotice } from "./ui";

const statusBadge: Record<KeyStatus, string> = {
  active: "badge badge-good",
  expired: "badge badge-muted",
  revoked: "badge badge-bad",
};

export function KeyList({
  keys,
  api,
  onChanged,
}: {
  keys: ApiKey[];
  api: Pick<AccountApi, "revokeKey">;
  onChanged: () => void;
}) {
  const action = useAsyncAction();
  const now = nowSeconds();

  async function revoke(id: string) {
    const ok = await action.run(
      () => api.revokeKey(id),
      "Unable to revoke the key",
    );
    if (ok) {
      onChanged();
    }
  }

  if (keys.length === 0) {
    return <p className="empty">You have no API keys.</p>;
  }
  return (
    <>
      <ErrorNotice message={action.error} />
      <ul className="item-list">
        {keys.map((key) => {
          const status = deriveKeyStatus(key, now);
          return (
            <li key={key.id} className="item-row">
              <div className="item-main">
                <strong>{key.name}</strong>
                <span className="item-meta">
                  {key.apps.join(", ")}
                  {key.scopes.length > 0
                    ? ` · scopes ${key.scopes.join(", ")}`
                    : ""}
                </span>
                <span className="item-meta">
                  Created {formatEpoch(key.createdAt)} ·{" "}
                  {status === "expired" ? "Expired" : "Expires"}{" "}
                  {formatEpoch(key.expiresAt)} · {formatLastUsed(key)}
                </span>
              </div>
              <span className={statusBadge[status]}>{status}</span>
              {status === "active" ? (
                <ConfirmButton
                  label="Revoke"
                  confirmLabel="Confirm revoke"
                  subject={key.name}
                  value={key.id}
                  disabled={action.busy}
                  onConfirm={revoke}
                />
              ) : (
                <span className="item-action-spacer" />
              )}
            </li>
          );
        })}
      </ul>
    </>
  );
}
