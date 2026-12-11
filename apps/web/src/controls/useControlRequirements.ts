import { useCallback, useLayoutEffect, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { withRequestTimeout } from "../shared/timeouts";
import { listControlRequirements, type ControlRequirement } from "./controlRequirementTransport";

type State = { status: "loading" } | { status: "error" } | { status: "ready"; requirements: ControlRequirement[] };

export type ReloadOutcome = "ok" | "access" | "error";

export function useControlRequirements(
  access: WorkspaceAccess, controlId: string, onAccessError: (failure: unknown) => boolean,
) {
  const [state, setState] = useState<State>({ status: "loading" });
  const lifetime = useRef<AbortController | null>(null);

  const load = useCallback(async (): Promise<ReloadOutcome> => {
    const signal = lifetime.current?.signal;
    if (!signal || signal.aborted) return "error";
    setState((previous) => (previous.status === "ready" ? previous : { status: "loading" }));
    try {
      const requirements = await listControlRequirements(access, controlId, withRequestTimeout(signal));
      if (signal.aborted) return "error";
      setState({ status: "ready", requirements });
      return "ok";
    } catch (failure) {
      if (signal.aborted) return "error";
      if (onAccessError(failure)) return "access";
      setState({ status: "error" });
      return "error";
    }
  }, [access, controlId, onAccessError]);

  useLayoutEffect(() => {
    const controller = new AbortController();
    lifetime.current = controller;
    void load();
    return () => controller.abort();
  }, [load]);

  return {
    state,
    reload: () => load(),
    retry: () => { setState({ status: "loading" }); void load(); },
  };
}
