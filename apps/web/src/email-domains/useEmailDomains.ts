import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useCallback, useLayoutEffect, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { apiErrorCode } from "../shared/apiError";
import { emailDomainKeys, emailDomainsQuery, isAccessFailure } from "./queries";
import {
  addEmailDomain, clearEmailDomainSchedule, removeEmailDomain, runEmailDomains, setEmailDomainSchedule,
  updateEmailDomain, type EmailDomains,
} from "./transport";

export type EmailDomainsStatus = "loading" | "ready" | "error" | "unavailable";
export type Failure = { failed: true; message: string };
export type NewDomain = { name: string; sendsMail: boolean; selectors: string[] };

const refusals: Record<string, string> = {
  invalid_domain: "Enter a domain such as example.com, and signing key names (DKIM) such as google. Domains that never send mail have no signing keys.",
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

export function useEmailDomains(access: WorkspaceAccess) {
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
    return true;
  }, [queryClient]);

  const readFailure = query.error;
  useLayoutEffect(() => {
    if (readFailure) rejectScope(readFailure);
  }, [readFailure, rejectScope]);

  const remember = { onSuccess: (next: EmailDomains) => queryClient.setQueryData(key, next) };
  const add = useMutation({ mutationFn: (domain: NewDomain) => addEmailDomain(access, domain), ...remember });
  const update = useMutation({
    mutationFn: ({ name, sendsMail, selectors }: NewDomain) => updateEmailDomain(access, name, { sendsMail, selectors }),
    ...remember,
  });
  const remove = useMutation({ mutationFn: (name: string) => removeEmailDomain(access, name), ...remember });
  const saveSchedule = useMutation({ mutationFn: (hours: number) => setEmailDomainSchedule(access, hours), ...remember });
  const clearSchedule = useMutation({ mutationFn: () => clearEmailDomainSchedule(access), ...remember });
  const run = useMutation({ mutationFn: () => runEmailDomains(access), ...remember });
  const busy = add.isPending || update.isPending || remove.isPending
    || saveSchedule.isPending || clearSchedule.isPending || run.isPending;

  async function act(write: () => Promise<EmailDomains>): Promise<EmailDomains | Failure> {
    try {
      return await write();
    } catch (failure) {
      if (rejectScope(failure)) return { failed: true, message: "" };
      const code = apiErrorCode(failure);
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
    update: (domain: NewDomain) => act(() => update.mutateAsync(domain)),
    remove: (name: string) => act(() => remove.mutateAsync(name)),
    setInterval: (hours: number) => act(() => saveSchedule.mutateAsync(hours)),
    clearSchedule: () => act(() => clearSchedule.mutateAsync()),
    run: () => act(() => run.mutateAsync()),
  };
}
