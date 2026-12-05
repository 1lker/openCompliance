import { useCallback, useLayoutEffect, useRef, useState } from "react";
import { ApiError, type WorkspaceAccess } from "../api";
import { ControlApiError, ControlScopeError } from "../controls/transport";
import { bounded } from "../program-scope/useScopeRecords";
import {
  addMember, changeRole, deactivateMember, listMembers, reissueCode,
  type MemberChange, type MemberDirectory, type MemberPreset, type MemberRole, type MemberRow, type NewMember,
} from "./transport";

export type MembersStatus = "loading" | "ready" | "error" | "unavailable";
export type MutationFailure = { code?: string; message: string };

/** The server no longer finds the member the action named: another operator changed or removed it. */
export const MEMBER_CHANGED = "member_changed";

const refusals: Record<string, string> = {
  member_exists: "This member ID is already in use in this workspace.",
  last_operator: "The workspace needs at least one administrator. Give another operator the Administrator preset first.",
  role_unchanged: "This member already has that role.",
  identity_linked: "This identity or member is already linked.",
  sign_in_method_unavailable: "Sign-in codes are not used in this workspace.",
  request_id_reused: "This request conflicts with one already saved. Review the details and try again.",
};
const MEMBER_CHANGED_MESSAGE = "This member was changed by another operator. The list now shows the current state.";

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
  const pendingRequest = useRef<{ key: string; id: string } | undefined>(undefined);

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

  /** An identical retry reuses its request ID, so the server answers it from the saved request. */
  const mutate = useCallback(async (key: string, run: (signal: AbortSignal, requestId: string) => Promise<MemberChange>):
    Promise<MemberChange | MutationFailure> => {
    const signal = lifetime.current?.signal;
    if (!signal || signal.aborted || busyRef.current) return { message: "" };
    busyRef.current = true;
    setBusy(true);
    const request = pendingRequest.current?.key === key ? pendingRequest.current : { key, id: crypto.randomUUID() };
    pendingRequest.current = request;
    try {
      const change = await run(bounded(signal), request.id);
      pendingRequest.current = undefined;
      if (!signal.aborted) {
        setDirectory((current) => current && { ...current, members: merge(current.members, [change.member]) });
      }
      return change;
    } catch (failure) {
      if (signal.aborted) return { message: "" };
      const code = failure instanceof ControlApiError ? failure.code : undefined;
      if (code === "request_id_reused") pendingRequest.current = undefined;
      if (failure instanceof ApiError && failure.status === 404) {
        void load();
        return { code: MEMBER_CHANGED, message: MEMBER_CHANGED_MESSAGE };
      }
      if (rejectScope(failure)) return { message: "" };
      return { code, message: (code && refusals[code]) || "Could not save the change. Try again." };
    } finally {
      busyRef.current = false;
      if (!signal.aborted) setBusy(false);
    }
  }, [load, rejectScope]);

  return {
    directory,
    status,
    paging,
    busy,
    retry: () => void load(),
    loadMore: () => void load(directory?.nextAfter ?? null),
    add: (input: NewMember) => mutate(JSON.stringify(["add", input]),
      (signal, requestId) => addMember(access, input, requestId, signal)),
    reissue: (memberId: string) => mutate(JSON.stringify(["code", memberId]),
      (signal, requestId) => reissueCode(access, memberId, requestId, signal)),
    changeRole: (memberId: string, role: MemberRole, presets: readonly MemberPreset[] = []) =>
      mutate(JSON.stringify(["role", memberId, role, presets]),
        (signal, requestId) => changeRole(access, memberId, role, presets, requestId, signal)),
    deactivate: (memberId: string) => mutate(JSON.stringify(["deactivate", memberId]),
      (signal, requestId) => deactivateMember(access, memberId, requestId, signal)),
  };
}

export function isFailure(result: MemberChange | MutationFailure): result is MutationFailure {
  return "message" in result;
}
