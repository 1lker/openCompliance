import { useMutation, useQueryClient } from "@tanstack/react-query";
import { useCallback, useLayoutEffect, useRef } from "react";
import type { WorkspaceAccess } from "../api";
import { isScopeFailure } from "../program-scope/useScopeRecords";
import { ApiError, isAuthError } from "../shared/apiError";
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
 * connection cache synchronized and aborting in-flight writes on unmount or workspace changes.
 */
export function useEntraRoster(access: WorkspaceAccess) {
  const queryClient = useQueryClient();
  const queryKey = entraConnectionKeys.connection(access);
  const keyRef = useRef(queryKey);
  keyRef.current = queryKey;
  const testsKey = entraConnectionKeys.tests(access);
  const testsKeyRef = useRef(testsKey);
  testsKeyRef.current = testsKey;
  const lifetime = useRef<AbortController | null>(null);
  const pendingRef = useRef(false);
  const toast = useActionToast();

  const mutation = useMutation({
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
    ): Promise<string | null> => {
      const mode = options?.mode ?? "quick";
      const signal = lifetime.current?.signal;
      if (!signal || signal.aborted || pendingRef.current) return null;
      const targetKey = keyRef.current;
      const targetTestsKey = testsKeyRef.current;
      pendingRef.current = true;
      try {
        const updated = await mutation.mutateAsync({ objectId, request, signal });
        if (signal.aborted) return null;
        queryClient.setQueryData(targetKey, updated);
        toast.done(options?.successMessage ?? defaultSuccessMessage(request.change));
        return null;
      } catch (failure) {
        if (signal.aborted) return null;
        if (isScopeFailure(failure)) {
          void queryClient.cancelQueries({ queryKey: targetKey, exact: true });
          queryClient.removeQueries({ queryKey: targetKey, exact: true });
          void queryClient.cancelQueries({ queryKey: targetTestsKey, exact: true });
          queryClient.removeQueries({ queryKey: targetTestsKey, exact: true });
          if (isAuthError(failure)) {
            return mode === "drawer"
              ? "Only an operator can change the Microsoft Entra ID roster."
              : null;
          }
          const unavailableMessage = "The Microsoft Entra ID connection is not available.";
          if (mode === "quick") toast.failed(unavailableMessage);
          return unavailableMessage;
        }
        const message = failureMessage(failure, request.change);
        void queryClient.invalidateQueries({ queryKey: targetKey, exact: true });
        if (mode === "quick") toast.failed(message);
        return message;
      } finally {
        pendingRef.current = false;
      }
    },
    [mutation, queryClient, toast],
  );

  return {
    busy: mutation.isPending,
    decide,
    clearFailures: toast.clearFailures,
  };
}
