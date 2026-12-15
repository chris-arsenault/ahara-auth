import type { LucideIcon } from "lucide-react";
import { useState, type ReactNode } from "react";

export function Panel({
  icon: Icon,
  title,
  description,
  children,
}: {
  icon: LucideIcon;
  title: string;
  description: ReactNode;
  children: ReactNode;
}) {
  return (
    <section className="panel" aria-label={title}>
      <header className="panel-header">
        <div>
          <h2>
            <Icon aria-hidden="true" size={20} />
            {title}
          </h2>
          {description ? (
            <p className="panel-description">{description}</p>
          ) : null}
        </div>
      </header>
      {children}
    </section>
  );
}

export function ErrorNotice({ message }: { message: string | null }) {
  if (!message) {
    return null;
  }
  return (
    <p className="notice notice-error" role="alert">
      {message}
    </p>
  );
}

export function LoadingNotice({ label }: { label: string }) {
  return (
    <p className="notice" role="status">
      {label}
    </p>
  );
}

/**
 * A destructive action that asks once inline before it runs. `onConfirm`
 * receives `value`, so list rows can share one handler.
 */
export function ConfirmButton({
  label,
  confirmLabel,
  subject,
  value,
  disabled,
  onConfirm,
}: {
  label: string;
  confirmLabel: string;
  /** What the action applies to, for the accessible name. */
  subject: string;
  value: string;
  disabled: boolean;
  onConfirm: (value: string) => void;
}) {
  const [asking, setAsking] = useState(false);
  if (!asking) {
    return (
      <button
        className="button button-quiet"
        type="button"
        aria-label={`${label} ${subject}`}
        disabled={disabled}
        onClick={() => setAsking(true)}
      >
        {label}
      </button>
    );
  }
  return (
    <span className="confirm-group">
      <button
        className="button button-danger"
        type="button"
        aria-label={`${confirmLabel} ${subject}`}
        disabled={disabled}
        onClick={() => {
          setAsking(false);
          onConfirm(value);
        }}
      >
        {confirmLabel}
      </button>
      <button
        className="button button-quiet"
        type="button"
        onClick={() => setAsking(false)}
      >
        Cancel
      </button>
    </span>
  );
}
