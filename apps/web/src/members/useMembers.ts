import { useCallback, useLayoutEffect, useRef, useState } from "react";
import { ApiError, type WorkspaceAccess } from "../api";
import { ControlApiError, ControlScopeError } from "../controls/transport";
import { bounded } from "../program-scope/useScopeRecords";
import {
  addMember, changeRole, deactivateMember, listMembers, reissueCode,
  type MemberChange, type MemberDirectory, type MemberRole, type MemberRow, type NewMember,
} from "./transport";

export type MembersStatus = "loading" | "ready" | "error" | "unavailable";
export type MutationFailure = { code?: string; message: string };

const refusals: Record<string, string> = {
  member_exists: "This member ID is already in use in this workspace.",
  last_operator: "The workspace needs at least one operator. Make another member an operator first.",
  role_unchanged: "This member already has that role.",
  identity_linked: "This identity or member is already linked.",
  sign_in_method_unavailable: "Sign-in codes are not used in this workspace.",
};

function merge(existing: MemberRow[], incoming: MemberRow[]) {
  const rows = new Map([...existing, ...incoming].map((row) => [row.memberId, row]));
  return [...rows.values()].sort((left, right) => (left.memberId < right.memberId ? -1 : 1));
}

export function useMembers(access: WorkspaceAccess, onAccessChange: (error?: ApiError) => void) {
  const [directory, setDirectory] = useState<MemberDirectory>();
  const [status, setStatus] = useState<MembersStatus>("loading");
  const [paging, setPaging] = useState<"idle" | "loading" | "error">("idle");
  const [busy, setBusy] = useState(false);
  const lifetime = useRef<AbortController | null>(null);
  const busyRef = useRef(false);

  const rejectScope = useCallback((failure: unknown) => {
    if (!(failure instanceof ControlScopeError)
      && !(failure instanceof ApiError && [401, 403, 404].includes(failure.status))) return false;
    lifetime.current?.abort();
    setDirectory(undefined);
    setStatus("unavailable");
    if (failure instanceof ApiError && (failure.status === 401 || failure.status === 403)) onAccessChange(failure);
    return true;
  }, [onAccessChange]);

  const load = useCallback(async (after: string | null = null) => {
    const signal = lifetime.current?.signal;
    if (!signal || signal.aborted) return;
    if (after) setPaging("loading"); else setStatus("loading");
    try {
      const page = await listMembers(access, after, bounded(signal));
      if (signal.aborted) return;
      setDirectory((current) => after && current ? { ...page, members: merge(current.members, page.members) } : page);
      setStatus("ready");
      setPaging("idle");
    } catch (failure) {
      if (signal.aborted || rejectScope(failure)) return;
      if (after) setPaging("error"); else setStatus("error");
    }
  }, [access, rejectScope]);

  useLayoutEffect(() => {
    const controller = new AbortController();
    lifetime.current = controller;
    void load();
    return () => controller.abort();
  }, [load]);

  const mutate = useCallback(async (run: (signal: AbortSignal) => Promise<MemberChange>):
    Promise<MemberChange | MutationFailure> => {
    const signal = lifetime.current?.signal;
    if (!signal || signal.aborted || busyRef.current) return { message: "" };
    busyRef.current = true;
    setBusy(true);
    try {
      const change = await run(bounded(signal));
      if (!signal.aborted) {
        setDirectory((current) => current && { ...current, members: merge(current.members, [change.member]) });
      }
      return change;
    } catch (failure) {
      if (!signal.aborted && rejectScope(failure)) return { message: "" };
      const code = failure instanceof ControlApiError ? failure.code : undefined;
      return { code, message: (code && refusals[code]) || "Could not save the change. Try again." };
    } finally {
      busyRef.current = false;
      if (!signal.aborted) setBusy(false);
    }
  }, [rejectScope]);

  return {
    directory,
    status,
    paging,
    busy,
    retry: () => void load(),
    loadMore: () => void load(directory?.nextAfter ?? null),
    add: (input: NewMember) => mutate((signal) => addMember(access, input, signal)),
    reissue: (memberId: string) => mutate((signal) => reissueCode(access, memberId, signal)),
    changeRole: (memberId: string, role: MemberRole) => mutate((signal) => changeRole(access, memberId, role, signal)),
    deactivate: (memberId: string) => mutate((signal) => deactivateMember(access, memberId, signal)),
  };
}

export function isFailure(result: MemberChange | MutationFailure): result is MutationFailure {
  return "message" in result;
}
