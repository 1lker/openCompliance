import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useCallback, useLayoutEffect, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { connectorCount, connectorText } from "../connectors/connectorText";
import { apiErrorCode } from "../shared/apiError";
import { WEBSITES_MAX } from "../shared/limits";
import { closeAfterRefusal } from "../ui/overlay/formAuthGuard";
import { isAccessFailure, websiteKeys, websitesQuery } from "./queries";
import {
  addWebsite, clearWebsiteSchedule, removeWebsite, runWebsites, setWebsiteSchedule, type Websites,
} from "./transport";

type WebsitesStatus = "loading" | "ready" | "error" | "unavailable";
type Failure = { failed: true; message: string };

const refusals: Record<string, string> = {
  get invalid_host_name() { return connectorText("providers.websites.enterAPublicHostName"); },
  get website_already_listed() { return connectorText("providers.websites.thisWebsiteIsAlreadyListed"); },
  get website_limit_reached() { return connectorText("providers.websites.websiteLimitReached", { amount: connectorCount(WEBSITES_MAX) }); },
  get invalid_schedule_interval() { return connectorText("providers.common.enterAWholeNumberOfHoursFrom12"); },
  get no_website_listed() { return connectorText("providers.websites.addAWebsiteFirst"); },
  get run_in_progress() { return connectorText("providers.common.aRunIsAlreadyInProgress"); },
  get not_found() { return connectorText("providers.websites.thisWebsiteIsNoLongerListed"); },
};
const genericText = () => connectorText("providers.emailDomains.theChangeWasNotSavedTryAgain");

export function isFailure<T>(result: T | Failure): result is Failure {
  return typeof result === "object" && result !== null && "failed" in result;
}

export function useWebsites(access: WorkspaceAccess) {
  const queryClient = useQueryClient();
  const key = websiteKeys.list(access);
  const keyRef = useRef(key);
  keyRef.current = key;
  const [unavailable, setUnavailable] = useState(false);
  const query = useQuery({ ...websitesQuery(access), enabled: !unavailable });

  const rejectScope = useCallback((failure: unknown) => {
    if (!isAccessFailure(failure)) return false;
    closeAfterRefusal(failure, () => {
      setUnavailable(true);
      void queryClient.cancelQueries({ queryKey: keyRef.current, exact: true });
      queryClient.removeQueries({ queryKey: keyRef.current, exact: true });
    });
    return true;
  }, [queryClient]);

  const readFailure = query.error;
  useLayoutEffect(() => {
    if (readFailure) rejectScope(readFailure);
  }, [readFailure, rejectScope]);

  const remember = { onSuccess: (next: Websites) => queryClient.setQueryData(key, next) };
  const add = useMutation({ mutationFn: (name: string) => addWebsite(access, name), ...remember });
  const remove = useMutation({ mutationFn: (name: string) => removeWebsite(access, name), ...remember });
  const saveSchedule = useMutation({ mutationFn: (hours: number) => setWebsiteSchedule(access, hours), ...remember });
  const clearSchedule = useMutation({ mutationFn: () => clearWebsiteSchedule(access), ...remember });
  const run = useMutation({ mutationFn: () => runWebsites(access), ...remember });
  const busy = add.isPending || remove.isPending || saveSchedule.isPending || clearSchedule.isPending || run.isPending;

  async function act(write: () => Promise<Websites>): Promise<Websites | Failure> {
    try {
      return await write();
    } catch (failure) {
      if (rejectScope(failure)) return { failed: true, message: "" };
      const code = apiErrorCode(failure);
      return { failed: true, message: (code && refusals[code]) || genericText() };
    }
  }

  const state = unavailable ? undefined : query.data;
  const status: WebsitesStatus = unavailable ? "unavailable"
    : query.isError ? "error" : state ? "ready" : "loading";

  return {
    state,
    status,
    busy,
    reload: () => query.refetch(),
    add: (name: string) => act(() => add.mutateAsync(name)),
    remove: (name: string) => act(() => remove.mutateAsync(name)),
    setInterval: (hours: number) => act(() => saveSchedule.mutateAsync(hours)),
    clearSchedule: () => act(() => clearSchedule.mutateAsync()),
    run: () => act(() => run.mutateAsync()),
  };
}
