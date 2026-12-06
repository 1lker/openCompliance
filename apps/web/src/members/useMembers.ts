import { keepPreviousData, useQuery, useQueryClient } from "@tanstack/react-query";
import { useCallback, useLayoutEffect, useRef, useState } from "react";
import { ApiError, type WorkspaceAccess } from "../api";
import { ControlApiError, ControlScopeError } from "../controls/transport";
import { isScopeFailure } from "../program-scope/useScopeRecords";
import { withRequestTimeout } from "../requestTimeout";
import { memberKeys } from "./queries";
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

/**
 * The workspace's member directory, one server page at a time. Page n reads after the cursor that ended page n - 1;
 * while another page loads, and after it fails, the page read last stays shown under the error banner so Pagination
 * and Retry stay in reach. A scope failure withdraws every page at once.
 */
export function useMembers(access: WorkspaceAccess, onAccessChange: (error?: ApiError) => void) {
  const queryClient = useQueryClient();
  const [cursors, setCursors] = useState<string[]>([]);
  const [unavailable, setUnavailable] = useState(false);
  const [busy, setBusy] = useState(false);
  const lifetime = useRef<AbortController | null>(null);
  const busyRef = useRef(false);
  const pendingRequest = useRef<{ key: string; id: string } | undefined>(undefined);

  const after = cursors.at(-1) ?? null;
  const family = memberKeys.all(access);
  const queryKey = memberKeys.page(access, after);
  const query = useQuery({
    queryKey,
    queryFn: ({ signal }) => listMembers(access, after, withRequestTimeout(signal)),
    placeholderData: keepPreviousData,
    enabled: !unavailable,
  });

  const kept = useRef<{ data: MemberDirectory; at: number; after: string | null } | undefined>(undefined);
  if (!unavailable && query.data !== undefined && !query.isPlaceholderData) {
    kept.current = { data: query.data, at: query.dataUpdatedAt, after };
  }
  const familyRef = useRef(family);
  familyRef.current = family;
  const afterRef = useRef(after);
  afterRef.current = after;
  const queryRef = useRef(query);
  queryRef.current = query;

  useLayoutEffect(() => {
    const controller = new AbortController();
    lifetime.current = controller;
    return () => controller.abort();
  }, []);

  const failure = query.error;
  useLayoutEffect(() => {
    if (unavailable || !failure || !isScopeFailure(failure)) return;
    lifetime.current?.abort();
    setUnavailable(true);
    kept.current = undefined;
    void queryClient.cancelQueries({ queryKey: familyRef.current });
    queryClient.removeQueries({ queryKey: familyRef.current });
    if (failure instanceof ControlScopeError) onAccessChange();
  }, [failure, onAccessChange, queryClient, unavailable]);

  const outOfScope = unavailable || (failure !== null && isScopeFailure(failure));
  // A page that failed before it was ever read shows the one read last.
  const shown = outOfScope ? undefined
    : query.data !== undefined
      ? { data: query.data, at: query.dataUpdatedAt, after: query.isPlaceholderData ? (kept.current?.after ?? after) : after }
      : query.isError ? kept.current : undefined;
  const shownAfterRef = useRef<string | null>(shown?.after ?? null);
  shownAfterRef.current = shown?.after ?? null;

  /** The page the open key read itself: not one shown while it loads, nor one kept after it failed. */
  const current = outOfScope || query.isPlaceholderData ? undefined : query.data;
  const nextAfter = current?.nextAfter ?? null;
  const settled = !query.isPlaceholderData && !query.isFetching;
  const status: MembersStatus = outOfScope
    ? "unavailable"
    : query.isError ? "error" : shown ? "ready" : "loading";

  const rejectScope = useCallback((error: unknown) => {
    if (!(error instanceof ControlScopeError)
      && !(error instanceof ApiError && [401, 403].includes(error.status))) return false;
    lifetime.current?.abort();
    setUnavailable(true);
    kept.current = undefined;
    void queryClient.cancelQueries({ queryKey: familyRef.current });
    queryClient.removeQueries({ queryKey: familyRef.current });
    onAccessChange(error instanceof ApiError ? error : undefined);
    return true;
  }, [onAccessChange, queryClient]);

  const applyMutation = useCallback((member: MemberRow, kind: "add" | "update") => {
    if (kind === "add") {
      const openAfter = afterRef.current;
      const openData = queryRef.current.data;
      if (openAfter === null) {
        const page1Key = memberKeys.page(access, null);
        queryClient.setQueryData<MemberDirectory>(page1Key, (existing) =>
          existing && { ...existing, members: merge(existing.members, [member]) });
        queryClient.removeQueries({
          queryKey: familyRef.current,
          predicate: (entry) => entry.queryKey.at(-1) !== null,
        });
        if (kept.current?.after === null) {
          kept.current = { ...kept.current, data: { ...kept.current.data, members: merge(kept.current.data.members, [member]) } };
        }
      } else if (openData && member.memberId > openAfter && (!openData.nextAfter || member.memberId <= openData.nextAfter)) {
        const openKey = memberKeys.page(access, openAfter);
        queryClient.setQueryData<MemberDirectory>(openKey, (existing) =>
          existing && { ...existing, members: merge(existing.members, [member]) });
        queryClient.removeQueries({
          queryKey: familyRef.current,
          predicate: (entry) => entry.queryKey.at(-1) !== openAfter,
        });
        if (kept.current && kept.current.after === openAfter) {
          kept.current = { ...kept.current, data: { ...kept.current.data, members: merge(kept.current.data.members, [member]) } };
        }
      } else {
        queryClient.removeQueries({
          queryKey: familyRef.current,
          predicate: (entry) => entry.queryKey.at(-1) !== null,
        });
        void queryClient.invalidateQueries({ queryKey: memberKeys.page(access, null), exact: true });
        setCursors([]);
      }
      return;
    }
    const targetAfter = shownAfterRef.current;
    const targetKey = memberKeys.page(access, targetAfter);
    queryClient.setQueryData<MemberDirectory>(targetKey, (existing) =>
      existing && { ...existing, members: merge(existing.members, [member]) });
    if (kept.current && kept.current.after === targetAfter) {
      kept.current = { ...kept.current, data: { ...kept.current.data, members: merge(kept.current.data.members, [member]) } };
    }
  }, [access, queryClient]);

  /** An identical retry reuses its request ID, so the server answers it from the saved request. */
  const mutate = useCallback(async (
    kind: "add" | "update",
    key: string,
    run: (signal: AbortSignal, requestId: string) => Promise<MemberChange>,
  ): Promise<MemberChange | MutationFailure> => {
    const signal = lifetime.current?.signal;
    if (!signal || signal.aborted || busyRef.current) return { message: "" };
    busyRef.current = true;
    setBusy(true);
    const request = pendingRequest.current?.key === key ? pendingRequest.current : { key, id: crypto.randomUUID() };
    pendingRequest.current = request;
    try {
      const change = await run(withRequestTimeout(signal), request.id);
      pendingRequest.current = undefined;
      if (!signal.aborted) applyMutation(change.member, kind);
      return change;
    } catch (error) {
      if (signal.aborted) return { message: "" };
      const code = error instanceof ControlApiError ? error.code : undefined;
      if (code === "request_id_reused") pendingRequest.current = undefined;
      if (error instanceof ApiError && error.status === 404) {
        queryClient.removeQueries({
          queryKey: familyRef.current,
          predicate: (entry) => entry.queryKey.at(-1) !== afterRef.current,
        });
        void queryRef.current.refetch();
        return { code: MEMBER_CHANGED, message: MEMBER_CHANGED_MESSAGE };
      }
      if (rejectScope(error)) return { message: "" };
      return { code, message: (code && refusals[code]) || "Could not save the change. Try again." };
    } finally {
      busyRef.current = false;
      if (!signal.aborted) setBusy(false);
    }
  }, [applyMutation, queryClient, rejectScope]);

  return {
    directory: shown?.data,
    loadedAt: shown?.at,
    current,
    status,
    isFetching: query.isFetching,
    busy,
    page: cursors.length + 1,
    hasMore: nextAfter !== null,
    settled,
    retry: () => {
      if (!outOfScope && !query.isFetching) void query.refetch();
    },
    /** Moves one page forward or back; ignored while a read is in flight, so a cursor is never used twice. */
    goTo: (target: number) => {
      if (!settled) return;
      if (target > cursors.length + 1 && nextAfter) setCursors([...cursors, nextAfter]);
      else if (target < cursors.length + 1) setCursors(cursors.slice(0, Math.max(target - 1, 0)));
    },
    add: (input: NewMember) => mutate("add", JSON.stringify(["add", input]),
      (signal, requestId) => addMember(access, input, requestId, signal)),
    reissue: (memberId: string) => mutate("update", JSON.stringify(["code", memberId]),
      (signal, requestId) => reissueCode(access, memberId, requestId, signal)),
    changeRole: (memberId: string, role: MemberRole, presets: readonly MemberPreset[] = []) =>
      mutate("update", JSON.stringify(["role", memberId, role, presets]),
        (signal, requestId) => changeRole(access, memberId, role, presets, requestId, signal)),
    deactivate: (memberId: string) => mutate("update", JSON.stringify(["deactivate", memberId]),
      (signal, requestId) => deactivateMember(access, memberId, requestId, signal)),
  };
}

export function isFailure(result: MemberChange | MutationFailure): result is MutationFailure {
  return "message" in result;
}
