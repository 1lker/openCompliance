import { useQueryClient } from "@tanstack/react-query";
import { useCallback, useLayoutEffect, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { ControlScopeError } from "../controls/transport";
import { useCursorPagedQuery } from "../data/useCursorPagedQuery";
import { ApiError, apiErrorCode, isAuthError } from "../shared/apiError";
import { EMAIL_MAX } from "../shared/limits";
import { createRequestId } from "../shared/requestId";
import { withRequestTimeout } from "../shared/timeouts";
import { refuseUnlessDeferred } from "../ui/overlay/formAuthGuard";
import { memberKeys } from "./queries";
import {
  addMember, changeRole, deactivateMember, listMembers, reissueCode,
  type MemberChange, type MemberDirectory, type MemberPreset, type MemberRole, type MemberRow, type NewMember,
} from "./transport";

export type MembersStatus = "loading" | "ready" | "error" | "unavailable";
export type MutationFailure = { code?: string; message: string };

/** The server no longer finds the member the action named: another operator changed or removed it. */
export const MEMBER_CHANGED = "member_changed";

/** Why the server refused a member change, by error code. */
export const memberRefusals: Readonly<Record<string, string>> = {
  member_exists: "This person is already a member of this workspace, or has an invitation waiting.",
  last_operator: "The workspace needs at least one administrator. Give another operator Administrator permissions first.",
  role_unchanged: "This member already has that role.",
  identity_linked: "This identity or member is already linked.",
  sign_in_method_unavailable: "Sign-in links are not used in this workspace.",
  request_id_reused: "This request conflicts with one already saved. Review the details and try again.",
};
const PERMISSIONS_UNCHANGED_MESSAGE = "This member already has those permissions.";
const MEMBER_CHANGED_MESSAGE = "This member was changed by another operator. The list now shows the current state.";

function merge(existing: MemberRow[], incoming: MemberRow[]) {
  const rows = new Map([...existing, ...incoming].map((row) => [row.memberId, row]));
  return [...rows.values()].sort((left, right) => (left.memberId < right.memberId ? -1 : 1));
}

function belongsOnPage1(existing: MemberDirectory, memberId: string) {
  return existing.nextAfter === null || memberId <= existing.nextAfter;
}

/** Matches the server's case-insensitive substring check on display name or contact email. */
export function memberMatchesSearch(member: MemberRow, search: string): boolean {
  const needle = search.trim().toLowerCase();
  if (!needle) return true;
  return (member.displayName?.toLowerCase().includes(needle) ?? false)
    || (member.contactEmail?.toLowerCase().includes(needle) ?? false);
}

/**
 * The workspace's member directory, one server page at a time. Page n reads after the cursor that ended page n - 1;
 * while another page or search loads, and after it fails, the page read last stays shown under the error banner so
 * Pagination and Retry stay in reach. A scope failure withdraws every page at once.
 */
export function useMembers(
  access: WorkspaceAccess,
  rawSearch: string,
  onAccessChange: (error?: ApiError) => void,
) {
  const queryClient = useQueryClient();
  const [busy, setBusy] = useState(false);
  const search = rawSearch.replace(/\0/g, "").trim().slice(0, EMAIL_MAX);
  const [pagedSearch, setPagedSearch] = useState(search);
  const searchChanged = pagedSearch !== search;
  const lifetime = useRef<AbortController | null>(null);
  const busyRef = useRef(false);
  const pendingRequest = useRef<{ key: string; id: string } | undefined>(undefined);

  const family = memberKeys.all(access);
  const familyRef = useRef(family);
  familyRef.current = family;
  const searchRef = useRef(search);
  searchRef.current = search;
  const shownSearchRef = useRef(search);
  const abortLifetime = useCallback(() => { lifetime.current?.abort(); }, []);

  const paged = useCursorPagedQuery<MemberDirectory>({
    family,
    pageKey: (after) => memberKeys.page(access, search, searchChanged ? null : after),
    read: (after, signal) => listMembers(access, searchChanged ? null : after, signal, search),
    getNextCursor: (page) => page.nextAfter,
    onWithdraw: abortLifetime,
  });
  const { withdraw, updateKept, resetToFirstPage, refetch } = paged;

  if (searchChanged) {
    setPagedSearch(search);
    if (paged.page > 1) resetToFirstPage();
  }

  if (paged.current !== undefined || !paged.data) {
    shownSearchRef.current = search;
  }
  const shownSearch = shownSearchRef.current;

  const afterRef = useRef(paged.cursor);
  afterRef.current = searchChanged ? null : paged.cursor;
  const shownAfterRef = useRef(paged.shownCursor);
  shownAfterRef.current = paged.shownCursor;
  const currentRef = useRef(paged.current);
  currentRef.current = paged.current;

  useLayoutEffect(() => {
    const controller = new AbortController();
    lifetime.current = controller;
    return () => controller.abort();
  }, []);

  const rejectScope = useCallback((error: unknown) => {
    if (!(error instanceof ControlScopeError) && !isAuthError(error)) return false;
    // A refused save in an open member drawer: the drawer holds the refusal with what was typed, and the list stays.
    if (isAuthError(error)) refuseUnlessDeferred(onAccessChange, error, withdraw);
    else withdraw();
    return true;
  }, [onAccessChange, withdraw]);

  const applyMutation = useCallback((member: MemberRow, kind: "add" | "update") => {
    const currentSearch = searchRef.current;
    if (kind === "add") {
      const openAfter = afterRef.current;
      const openData = currentRef.current;
      if (!memberMatchesSearch(member, currentSearch)) {
        queryClient.removeQueries({
          queryKey: familyRef.current,
          predicate: (entry) => entry.queryKey.at(-2) !== currentSearch || entry.queryKey.at(-1) !== openAfter,
        });
        return;
      }
      if (openAfter === null) {
        const page1Key = memberKeys.page(access, currentSearch, null);
        queryClient.setQueryData<MemberDirectory>(page1Key, (existing) =>
          existing && belongsOnPage1(existing, member.memberId)
            ? { ...existing, members: merge(existing.members, [member]) }
            : existing);
        queryClient.removeQueries({
          queryKey: familyRef.current,
          predicate: (entry) => entry.queryKey.at(-2) !== currentSearch || entry.queryKey.at(-1) !== null,
        });
        updateKept(null, (existing) =>
          belongsOnPage1(existing, member.memberId)
            ? { ...existing, members: merge(existing.members, [member]) }
            : existing);
      } else if (openData && member.memberId > openAfter && (!openData.nextAfter || member.memberId <= openData.nextAfter)) {
        const openKey = memberKeys.page(access, currentSearch, openAfter);
        queryClient.setQueryData<MemberDirectory>(openKey, (existing) =>
          existing && { ...existing, members: merge(existing.members, [member]) });
        queryClient.removeQueries({
          queryKey: familyRef.current,
          predicate: (entry) => entry.queryKey.at(-2) !== currentSearch || entry.queryKey.at(-1) !== openAfter,
        });
        updateKept(openAfter, (existing) => ({ ...existing, members: merge(existing.members, [member]) }));
      } else {
        queryClient.removeQueries({
          queryKey: familyRef.current,
          predicate: (entry) => entry.queryKey.at(-2) !== currentSearch || entry.queryKey.at(-1) !== null,
        });
        void queryClient.invalidateQueries({ queryKey: memberKeys.page(access, currentSearch, null), exact: true });
        resetToFirstPage();
      }
      return;
    }
    const targetAfter = shownAfterRef.current;
    const targetKey = memberKeys.page(access, shownSearchRef.current, targetAfter);
    queryClient.setQueriesData<MemberDirectory>({ queryKey: familyRef.current }, (existing) =>
      existing && existing.members.some((row) => row.memberId === member.memberId)
        ? { ...existing, members: merge(existing.members, [member]) }
        : existing);
    queryClient.setQueryData<MemberDirectory>(targetKey, (existing) =>
      existing && { ...existing, members: merge(existing.members, [member]) });
    updateKept(targetAfter, (existing) => ({ ...existing, members: merge(existing.members, [member]) }));
  }, [access, queryClient, resetToFirstPage, updateKept]);

  /** An identical retry reuses its request ID, so the server answers it from the saved request. */
  const mutate = useCallback(async (
    kind: "add" | "update",
    key: string,
    run: (signal: AbortSignal, requestId: string) => Promise<MemberChange>,
    refusalOverrides?: Readonly<Record<string, string>>,
  ): Promise<MemberChange | MutationFailure> => {
    const signal = lifetime.current?.signal;
    if (!signal || signal.aborted || busyRef.current) return { message: "" };
    busyRef.current = true;
    setBusy(true);
    const request = pendingRequest.current?.key === key ? pendingRequest.current : { key, id: createRequestId() };
    pendingRequest.current = request;
    try {
      const change = await run(withRequestTimeout(signal), request.id);
      pendingRequest.current = undefined;
      if (!signal.aborted) applyMutation(change.member, kind);
      return change;
    } catch (error) {
      if (signal.aborted) return { message: "" };
      const code = apiErrorCode(error);
      if (code === "request_id_reused") pendingRequest.current = undefined;
      if (error instanceof ApiError && error.status === 404) {
        queryClient.removeQueries({
          queryKey: familyRef.current,
          predicate: (entry) => entry.queryKey.at(-2) !== searchRef.current || entry.queryKey.at(-1) !== afterRef.current,
        });
        refetch();
        return { code: MEMBER_CHANGED, message: MEMBER_CHANGED_MESSAGE };
      }
      if (rejectScope(error)) return { message: "" };
      return {
        code,
        message: (code && (refusalOverrides?.[code] ?? memberRefusals[code])) || "Could not save the change. Try again.",
      };
    } finally {
      busyRef.current = false;
      if (!signal.aborted) setBusy(false);
    }
  }, [applyMutation, queryClient, refetch, rejectScope]);

  return {
    directory: paged.data,
    loadedAt: paged.loadedAt,
    current: paged.current,
    status: paged.status,
    isFetching: paged.isFetching,
    busy,
    page: paged.page,
    hasMore: paged.hasMore,
    settled: paged.settled,
    search,
    shownSearch,
    retry: paged.retry,
    goTo: paged.goTo,
    add: (input: NewMember) => mutate("add", JSON.stringify(["add", input]),
      (signal, requestId) => addMember(access, input, requestId, signal)),
    reissue: (memberId: string) => mutate("update", JSON.stringify(["code", memberId]),
      (signal, requestId) => reissueCode(access, memberId, requestId, signal)),
    changeRole: (memberId: string, role: MemberRole, presets: readonly MemberPreset[] = []) =>
      mutate(
        "update",
        JSON.stringify(["role", memberId, role, presets]),
        (signal, requestId) => changeRole(access, memberId, role, presets, requestId, signal),
        presets.length > 0 ? { role_unchanged: PERMISSIONS_UNCHANGED_MESSAGE } : undefined,
      ),
    deactivate: (memberId: string) => mutate("update", JSON.stringify(["deactivate", memberId]),
      (signal, requestId) => deactivateMember(access, memberId, requestId, signal)),
    /** Shows a member a handover changed in its own transaction, as a change made here shows it. */
    applyChange: (member: MemberRow) => applyMutation(member, "update"),
  };
}

export function isFailure<T extends object = MemberChange>(result: T | MutationFailure): result is MutationFailure {
  return "message" in result;
}
