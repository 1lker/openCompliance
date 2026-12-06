import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useCallback, useLayoutEffect, useRef, useState } from "react";
import { ApiError, type WorkspaceAccess } from "../api";
import { ControlApiError } from "../controls/transport";
import { emailDomainKeys, emailDomainsQuery, isAccessFailure } from "./queries";
import {
  addEmailDomain, clearEmailDomainSchedule, removeEmailDomain, runEmailDomains, setEmailDomainSchedule,
  type EmailDomains,
} from "./transport";

export type EmailDomainsStatus = "loading" | "ready" | "error" | "unavailable";
export type Failure = { failed: true; message: string };
export type NewDomain = { name: string; sendsMail: boolean; selectors: string[] };

const refusals: Record<string, string> = {
  invalid_domain: "Enter a domain such as example.com, and selectors as plain names such as google. A parked domain has no selectors.",
  domain_already_listed: "This domain is already listed.",
  invalid_schedule_interval: "Enter a whole number of hours from 1 to 168.",
  no_domain_listed: "Add a domain first.",
  run_in_progress: "A run is already in progress.",
  not_found: "This domain is no longer listed.",
};
const GENERIC = "The change was not saved. Try again.";

export function isFailure<T>(result: T | Failure): result is Failure {
  return typeof result === "object" && result !== null && "failed" in result;
}

export function useEmailDomains(access: WorkspaceAccess, onAccessChange: (error?: ApiError) => void) {
  const queryClient = useQueryClient();
  const key = emailDomainKeys.list(access);
  const keyRef = useRef(key);
  keyRef.current = key;
  const [unavailable, setUnavailable] = useState(false);
  const query = useQuery({ ...emailDomainsQuery(access), enabled: !unavailable });

  const rejectScope = useCallback((failure: unknown) => {
    if (!isAccessFailure(failure)) return false;
    setUnavailable(true);
    void queryClient.cancelQueries({ queryKey: keyRef.current, exact: true });
    queryClient.removeQueries({ queryKey: keyRef.current, exact: true });
    if (failure instanceof ApiError) onAccessChange(failure);
    return true;
  }, [onAccessChange, queryClient]);

  const readFailure = query.error;
  useLayoutEffect(() => {
    if (readFailure) rejectScope(readFailure);
  }, [readFailure, rejectScope]);

  const remember = { onSuccess: (next: EmailDomains) => queryClient.setQueryData(key, next) };
  const add = useMutation({ mutationFn: (domain: NewDomain) => addEmailDomain(access, domain), ...remember });
  const remove = useMutation({ mutationFn: (name: string) => removeEmailDomain(access, name), ...remember });
  const saveSchedule = useMutation({ mutationFn: (hours: number) => setEmailDomainSchedule(access, hours), ...remember });
  const clearSchedule = useMutation({ mutationFn: () => clearEmailDomainSchedule(access), ...remember });
  const run = useMutation({ mutationFn: () => runEmailDomains(access), ...remember });
  const busy = add.isPending || remove.isPending || saveSchedule.isPending || clearSchedule.isPending || run.isPending;

  async function act(write: () => Promise<EmailDomains>): Promise<EmailDomains | Failure> {
    try {
      return await write();
    } catch (failure) {
      if (rejectScope(failure)) return { failed: true, message: "" };
      const code = failure instanceof ControlApiError ? failure.code : undefined;
      return { failed: true, message: (code && refusals[code]) || GENERIC };
    }
  }

  const state = unavailable ? undefined : query.data;
  const status: EmailDomainsStatus = unavailable ? "unavailable"
    : query.isError ? "error" : state ? "ready" : "loading";

  return {
    state,
    status,
    busy,
    reload: () => query.refetch(),
    add: (domain: NewDomain) => act(() => add.mutateAsync(domain)),
    remove: (name: string) => act(() => remove.mutateAsync(name)),
    setInterval: (hours: number) => act(() => saveSchedule.mutateAsync(hours)),
    clearSchedule: () => act(() => clearSchedule.mutateAsync()),
    run: () => act(() => run.mutateAsync()),
  };
}
