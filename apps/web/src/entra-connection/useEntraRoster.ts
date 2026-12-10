import { useMutation, useQueryClient } from "@tanstack/react-query";
import { useCallback, useLayoutEffect, useRef } from "react";
import type { WorkspaceAccess } from "../api";
import { ApiError } from "../shared/apiError";
import { withRequestTimeout } from "../shared/timeouts";
import { useActionToast } from "../ui/feedback";
import { entraConnectionKeys } from "./queries";
import {
  decideEntraRoster,
  type EntraRosterChange,
  type EntraRosterRequest,
} from "./rosterTransport";

export type EntraRosterDecideOptions = {
  /** `"quick"` shows failure toasts; `"drawer"` returns the error string for inline drawer banners. */
  mode?: "quick" | "drawer";
  successMessage?: string;
};

export type EntraRosterDecideResult =
  | { status: "ok" }
  | { status: "ignored" }
  | { status: "error"; message: string };

function defaultSuccessMessage(change: EntraRosterChange): string {
  switch (change) {
    case "expected":
      return "Added to the roster";
    case "excluded":
      return "Excluded from the check";
    case "removed":
      return "Removed from the roster";
  }
}

function failureMessage(failure: unknown, change: EntraRosterChange): string {
  if (failure instanceof ApiError) {
    if (failure.status === 409 && failure.code === "roster_entry_not_found") {
      return "That account is no longer in the roster.";
    }
    if (failure.status === 400) {
      return change === "excluded"
        ? "The exclusion could not be saved. Check the reason and date."
        : "Check the account details and try again.";
    }
  }
  return change === "excluded"
    ? "The exclusion could not be saved. Try again."
    : "The roster could not be changed. Try again.";
}

/**
 * Records Microsoft Entra ID administrator roster decisions through TanStack Query, keeping the
 * connection cache synchronized, routing scope failures through the parent connection hook, and
 * aborting in-flight writes on unmount or workspace changes.
 */
export function useEntraRoster(
  access: WorkspaceAccess,
  rejectScope: (failure: unknown) => boolean,
) {
  const queryClient = useQueryClient();
  const queryKey = entraConnectionKeys.connection(access);
  const keyRef = useRef(queryKey);
  keyRef.current = queryKey;
  const lifetime = useRef<AbortController | null>(null);
  const pendingRef = useRef(false);
  const toast = useActionToast();

  const { mutateAsync, isPending: busy } = useMutation({
    mutationFn: ({
      objectId,
      request,
      signal,
    }: {
      objectId: string;
      request: EntraRosterRequest;
      signal: AbortSignal;
    }) => decideEntraRoster(access, objectId, request, withRequestTimeout(signal)),
  });

  useLayoutEffect(() => {
    const controller = new AbortController();
    lifetime.current = controller;
    pendingRef.current = false;
    return () => controller.abort();
  }, [access]);

  const decide = useCallback(
    async (
      objectId: string,
      request: EntraRosterRequest,
      options?: EntraRosterDecideOptions,
    ): Promise<EntraRosterDecideResult> => {
      const mode = options?.mode ?? "quick";
      const signal = lifetime.current?.signal;
      if (!signal || signal.aborted || pendingRef.current) return { status: "ignored" };
      const targetKey = keyRef.current;
      pendingRef.current = true;
      try {
        await queryClient.cancelQueries({ queryKey: targetKey, exact: true });
        if (signal.aborted) return { status: "ignored" };
        const updated = await mutateAsync({ objectId, request, signal });
        if (signal.aborted) return { status: "ignored" };
        await queryClient.cancelQueries({ queryKey: targetKey, exact: true });
        if (signal.aborted) return { status: "ignored" };
        queryClient.setQueryData(targetKey, updated);
        toast.done(options?.successMessage ?? defaultSuccessMessage(request.change));
        return { status: "ok" };
      } catch (failure) {
        if (signal.aborted || rejectScope(failure)) return { status: "ignored" };
        const message = failureMessage(failure, request.change);
        void queryClient.invalidateQueries({ queryKey: targetKey, exact: true });
        if (mode === "quick") toast.failed(message);
        return { status: "error", message };
      } finally {
        if (!signal.aborted) pendingRef.current = false;
      }
    },
    [mutateAsync, queryClient, rejectScope, toast],
  );

  return {
    busy,
    decide,
    clearFailures: toast.clearFailures,
  };
}
