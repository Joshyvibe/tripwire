"use client";
// Load a tenant API path and refresh it on a timer. List pages use this; the run
// page is live over the WebSocket instead. State is only set in promise callbacks.
import { useCallback, useEffect, useState } from "react";

import { api } from "./api";

export function usePolled<T>(path: string, everyMs = 10000) {
  const [data, setData] = useState<T | null>(null);
  const [error, setError] = useState<string | null>(null);

  const reload = useCallback(() => {
    api<T>(path)
      .then((d) => { setData(d); setError(null); })
      .catch((e: unknown) => setError(e instanceof Error ? e.message : "Something went wrong"));
  }, [path]);

  useEffect(() => {
    reload();
    const t = setInterval(reload, everyMs);
    return () => clearInterval(t);
  }, [reload, everyMs]);

  return { data, error, reload };
}
