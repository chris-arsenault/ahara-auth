import { useCallback, useEffect, useState } from "react";
import { errorMessage } from "./apiCore";

export type AsyncData<T> =
  | { status: "loading" }
  | { status: "ready"; value: T }
  | { status: "error"; message: string };

/**
 * Loads data when `load` changes and on `reload()`. `load` must be stable
 * (a bound API method or a useCallback). A reload keeps showing the previous
 * value until the new one arrives.
 */
export function useAsyncData<T>(load: () => Promise<T>) {
  const [state, setState] = useState<AsyncData<T>>({ status: "loading" });
  const [version, setVersion] = useState(0);

  useEffect(() => {
    let active = true;
    load().then(
      (value) => {
        if (active) {
          setState({ status: "ready", value });
        }
      },
      (error: unknown) => {
        if (active) {
          setState({
            status: "error",
            message: errorMessage(error, "Unable to load"),
          });
        }
      },
    );
    return () => {
      active = false;
    };
  }, [load, version]);

  const reload = useCallback(() => setVersion((current) => current + 1), []);
  return { state, reload };
}

/** Runs one user action at a time and keeps its error message. */
export function useAsyncAction() {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const run = useCallback(
    async (action: () => Promise<unknown>, fallback = "Action failed") => {
      setBusy(true);
      setError(null);
      try {
        await action();
        return true;
      } catch (caught) {
        setError(errorMessage(caught, fallback));
        return false;
      } finally {
        setBusy(false);
      }
    },
    [],
  );

  const clearError = useCallback(() => setError(null), []);
  return { busy, error, run, clearError };
}
