import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Pagination } from "@astryxdesign/core/Pagination";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { workspaceHref } from "../routes/paths";
import { EMAIL_MAX, SEARCH_DEBOUNCE_MS } from "../shared/limits";
import { useActionToast } from "../ui/feedback";
import { ContentStack, FilterBar, Page, PageFailure } from "../ui/layout";
import { ConfirmDialog } from "../ui/overlay/Dialogs";
import { focusAfterClosingModals, OverlayPresence } from "../ui/overlay/OverlayPresence";
import type { NavigateSearchOptions } from "../workspace-session/useWorkspaceNavigation";
import { WorkspacePending } from "../WorkspaceFeedback";
import AddMemberDialog from "./AddMemberDialog";
import ChangePresetsDialog from "./ChangePresetsDialog";
import ChangeRoleDialog from "./ChangeRoleDialog";
import HandoverDrawer, { type HandoverInput, type HandoverPurpose } from "./HandoverDrawer";
import { memberInSentence, memberLabel } from "../people/personRecord";
import { formatMemberPeekParam, MemberPeek, parseMemberPeekParam } from "./MemberPeek";
import MemberTable, { type MemberAction } from "./MemberTable";
import OneTimeCodeDialog from "./OneTimeCodeDialog";
import {
  memberRoles, presetLabels, type MemberPreset, type MemberRole, type MemberRow, type OneTimeCode, type OwnedWork,
  type OwnedWorkGroup, type RoleChange,
} from "./transport";
import { useHandover } from "./useHandover";
import { isFailure, MEMBER_CHANGED, memberMatchesSearch, useMembers, type MutationFailure } from "./useMembers";

export const ADD_MEMBER_BUTTON_ID = "add-member";
const REISSUE_REFUSALS: ReadonlySet<string> = new Set(["sign_in_method_unavailable", "request_id_reused"]);

function sanitizeMemberSearchInput(value: string): string {
  return value.replace(/\0/g, "").slice(0, EMAIL_MAX);
}

function normalizeMemberSearch(value: string): string {
  return value.replace(/\0/g, "").trim().slice(0, EMAIL_MAX);
}

function parseMemberSearch(search: string): string {
  return normalizeMemberSearch(new URLSearchParams(search).get("q") ?? "");
}

function buildMembersViewSearch(q: string, peekId?: string | null): string {
  const params = new URLSearchParams({ view: "members" });
  const trimmed = normalizeMemberSearch(q);
  if (trimmed) params.set("q", trimmed);
  if (peekId) params.set("peek", formatMemberPeekParam(peekId));
  return `?${params.toString()}`;
}

type Task =
  | { kind: "role"; member: MemberRow & { role: MemberRole }; fromPeek?: boolean }
  | { kind: "presets"; member: MemberRow; fromPeek?: boolean }
  | { kind: "deactivate"; member: MemberRow; error?: string; fromPeek?: boolean }
  | {
    kind: "handover";
    member: MemberRow;
    purpose: HandoverPurpose;
    groups: OwnedWorkGroup[];
    change?: RoleChange;
    error?: string;
    fromPeek?: boolean;
  }
  | { kind: "code"; member: MemberRow; code: OneTimeCode; returnTo: FocusTarget };

/** Where keyboard focus goes once a dialog closes: a row's action menu, the add button, the reopened peek, or the page heading. */
type FocusTarget = { kind: "menu"; memberId: string } | { kind: "add" } | { kind: "heading" } | { kind: "peek" };

function focusElement(target: FocusTarget) {
  if (target.kind === "add") return document.getElementById(ADD_MEMBER_BUTTON_ID);
  if (target.kind === "menu") {
    const menu = document.querySelector<HTMLElement>(`button[data-member-actions="${CSS.escape(target.memberId)}"]`);
    if (menu) return menu;
  }
  const heading = document.querySelector<HTMLElement>("main h1");
  if (heading && !heading.hasAttribute("tabindex")) heading.tabIndex = -1;
  return heading;
}

/** After a deactivation the row loses its menu, so focus moves to the next row that still has one. */
function nextMenuTarget(members: readonly MemberRow[], memberId: string): FocusTarget {
  const index = members.findIndex((row) => row.memberId === memberId);
  const candidates = [...members.slice(index + 1), ...members.slice(0, Math.max(index, 0)).reverse()];
  const next = candidates.find((row) => row.role !== null);
  return next ? { kind: "menu", memberId: next.memberId } : { kind: "heading" };
}

export default function MembersView({
  access,
  search = "",
  addRequest,
  onNavigateSearch,
  onAccessChange,
}: {
  access: WorkspaceAccess;
  search?: string;
  addRequest: number;
  onNavigateSearch?: (search: string, options?: NavigateSearchOptions) => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const [localSearch, setLocalSearch] = useState<string | null>(null);
  const activeSearch = onNavigateSearch ? search : (localSearch ?? search);
  const urlSearch = useMemo(() => parseMemberSearch(activeSearch), [activeSearch]);
  const activePeekId = useMemo(
    () => parseMemberPeekParam(new URLSearchParams(activeSearch).get("peek")),
    [activeSearch],
  );
  const vm = useMembers(access, urlSearch, onAccessChange);
  const handover = useHandover(access);
  const [checking, setChecking] = useState(false);
  const toast = useActionToast();
  const [adding, setAdding] = useState(false);
  const [addError, setAddError] = useState("");
  const [task, setTask] = useState<Task>();
  const [roleError, setRoleError] = useState("");
  const [focusTarget, setFocusTarget] = useState<FocusTarget>();
  const [searchDraft, setSearchDraft] = useState(urlSearch);
  const lastCommittedQRef = useRef(urlSearch);
  const urlSearchRef = useRef(urlSearch);
  urlSearchRef.current = urlSearch;
  const activeSearchRef = useRef(activeSearch);
  activeSearchRef.current = activeSearch;
  const onNavigateSearchRef = useRef(onNavigateSearch);
  onNavigateSearchRef.current = onNavigateSearch;
  const seenRequest = useRef(addRequest);
  const closeFocusCleanupRef = useRef<(() => void) | null>(null);
  const debounceTimerRef = useRef<number | null>(null);
  const members = vm.directory?.members;

  const cancelPendingSearch = useCallback(() => {
    if (debounceTimerRef.current !== null) {
      window.clearTimeout(debounceTimerRef.current);
      debounceTimerRef.current = null;
    }
  }, []);

  const searchInputRef = useCallback((input: HTMLInputElement | null) => {
    if (input) input.maxLength = EMAIL_MAX;
  }, []);

  useEffect(() => () => {
    cancelPendingSearch();
  }, [cancelPendingSearch]);

  useEffect(() => {
    if (urlSearch !== lastCommittedQRef.current) {
      cancelPendingSearch();
      lastCommittedQRef.current = urlSearch;
      setSearchDraft(urlSearch);
    }
  }, [cancelPendingSearch, urlSearch]);

  const navigateSearch = useCallback((nextSearch: string, options?: NavigateSearchOptions) => {
    if (onNavigateSearchRef.current) {
      onNavigateSearchRef.current(nextSearch, options);
    } else {
      setLocalSearch(nextSearch);
    }
  }, []);

  const openPeek = useCallback((memberId: string, replace: boolean) => {
    navigateSearch(buildMembersViewSearch(urlSearchRef.current, memberId), { replace, settled: true });
  }, [navigateSearch]);

  const closePeek = useCallback(() => {
    navigateSearch(buildMembersViewSearch(urlSearchRef.current, null), {
      replace: true,
      unwindPeek: true,
      settled: true,
    });
  }, [navigateSearch]);

  const memberPeekHref = useCallback((memberId: string) => {
    const params: Record<string, string> = { peek: formatMemberPeekParam(memberId) };
    if (urlSearch) params.q = urlSearch;
    return workspaceHref("members", params);
  }, [urlSearch]);

  const handlePageChange = useCallback((target: number) => {
    if (!vm.settled || target < 1 || target === vm.page) return;
    if (activePeekId !== null) {
      navigateSearch(buildMembersViewSearch(urlSearchRef.current, null), { replace: true, settled: true });
    }
    vm.goTo(target);
  }, [activePeekId, navigateSearch, vm]);

  const commitSearch = useCallback((draft: string) => {
    const trimmed = normalizeMemberSearch(draft);
    lastCommittedQRef.current = trimmed;
    const params = new URLSearchParams(activeSearchRef.current);
    const hasQueryParam = params.has("q");
    const hasPeekParam = params.has("peek");
    if (trimmed === urlSearchRef.current && (trimmed !== "" || !hasQueryParam) && !hasPeekParam) return;
    navigateSearch(buildMembersViewSearch(trimmed), { replace: true, settled: true });
  }, [navigateSearch]);

  function handleSearchChange(value: string) {
    const next = sanitizeMemberSearchInput(value);
    setSearchDraft(next);
    cancelPendingSearch();
    if (next.trim() === "") {
      commitSearch("");
      return;
    }
    debounceTimerRef.current = window.setTimeout(() => {
      debounceTimerRef.current = null;
      commitSearch(next);
    }, SEARCH_DEBOUNCE_MS);
  }

  function clearSearch() {
    cancelPendingSearch();
    setSearchDraft("");
    commitSearch("");
  }

  useEffect(() => {
    if (addRequest === seenRequest.current) return;
    seenRequest.current = addRequest;
    toast.clearFailures();
    setAddError("");
    setAdding(true);
  }, [addRequest]);

  useEffect(() => () => {
    closeFocusCleanupRef.current?.();
    closeFocusCleanupRef.current = null;
  }, []);

  useEffect(() => {
    if (task || adding) {
      closeFocusCleanupRef.current?.();
      closeFocusCleanupRef.current = null;
      return;
    }
    if (!focusTarget) return;
    const target = focusTarget;
    setFocusTarget(undefined);
    if (target.kind === "peek") return;
    closeFocusCleanupRef.current?.();
    closeFocusCleanupRef.current = focusAfterClosingModals(() => focusElement(target));
  }, [focusTarget, task, adding, members]);

  function closeTask(target: FocusTarget) {
    setTask(undefined);
    setRoleError("");
    setFocusTarget(target);
  }

  function act(member: MemberRow, action: MemberAction, fromPeek = false) {
    if (action !== "code") toast.clearFailures();
    if (action === "role" && member.role) setTask({ kind: "role", member: { ...member, role: member.role }, fromPeek });
    else if (action === "presets") setTask({ kind: "presets", member, fromPeek });
    else if (action === "deactivate") void startDeactivation(member, fromPeek);
    else if (action === "code") void reissue(member, fromPeek);
  }

  /**
   * The list has already reloaded; the open dialog closes and an error toast says why the action did not
   * apply. Only an add offers Retry, with the same input: an action on a member the server no longer finds
   * gets the same answer again.
   */
  function memberChanged(result: MutationFailure, close: () => void, retry?: () => void) {
    if (result.code !== MEMBER_CHANGED) return false;
    close();
    toast.failed(result.message, { retry });
    return true;
  }

  /**
   * Reads the work the member owns before a deactivation or a role change. `null` when the change can go ahead (no
   * work to hand over), the groups to hand over, or a failure whose message the caller shows.
   */
  async function workToHandOver(member: MemberRow, change: RoleChange | null): Promise<OwnedWorkGroup[] | MutationFailure | null> {
    setChecking(true);
    try {
      const work: OwnedWork | MutationFailure | null = await handover.readOwnedWork(member.memberId, change);
      if (work === null) return { message: "" };
      if ("message" in work) return work;
      const groups = work.groups.filter((group) => group.total > 0 && (change === null || !group.memberMayOwn));
      return groups.length > 0 ? groups : null;
    } finally {
      setChecking(false);
    }
  }

  async function startDeactivation(member: MemberRow, fromPeek = false) {
    if (checking) return;
    const groups = await workToHandOver(member, null);
    if (groups !== null && !Array.isArray(groups)) {
      if (groups.message) toast.failed(groups.message, { retry: () => void startDeactivation(member, fromPeek) });
      return;
    }
    setTask(groups
      ? { kind: "handover", member, purpose: "deactivate", groups, fromPeek }
      : { kind: "deactivate", member, fromPeek });
  }

  /** Whether the role change can be saved now; otherwise the handover drawer opens first or the dialog shows why not. */
  async function readyForRoleChange(member: MemberRow, change: RoleChange, fromPeek: boolean): Promise<boolean> {
    const groups = await workToHandOver(member, change);
    if (groups === null) return true;
    if (!Array.isArray(groups)) {
      if (groups.message) setRoleError(groups.message);
      return false;
    }
    setRoleError("");
    setTask({ kind: "handover", member, purpose: "role", groups, change, fromPeek });
    return false;
  }

  async function handOver(active: Extract<Task, { kind: "handover" }>, input: HandoverInput) {
    let handedOver = 0;
    if (input.assignments.length > 0) {
      const result = await handover.handOver(active.member.memberId, input);
      if (isFailure(result)) {
        if (result.message) setTask({ ...active, error: result.message });
        return;
      }
      if (result.skipped.length > 0) {
        const fresh = await workToHandOver(active.member, active.change ?? null);
        const groups = Array.isArray(fresh) ? fresh : active.groups;
        setTask({
          ...active,
          groups,
          error: `${result.skipped.length === 1 ? "1 item was" : `${result.skipped.length} items were`} not handed over: the new owner may not own it, or it changed. Choose again.`,
        });
        return;
      }
      handedOver = result.handedOver;
    }
    const handed = handedOver === 1 ? " 1 item was handed over." : handedOver > 1 ? ` ${handedOver} items were handed over.` : "";
    if (active.purpose === "deactivate") {
      await deactivate(active.member, active.fromPeek, handed);
    } else if (active.change && active.member.role) {
      const member = { ...active.member, role: active.member.role };
      if (active.change.presets.length > 0) await savePresets(member, active.change.presets, active.fromPeek, handed);
      else await saveRole(member, active.change.role, active.fromPeek, handed);
    }
  }

  async function reissue(member: MemberRow, fromPeek = false) {
    const result = await vm.reissue(member.memberId);
    if (isFailure(result)) {
      if (memberChanged(result, () => setFocusTarget({ kind: "heading" }))) return;
      if (result.message) {
        const isRefusal = result.code !== undefined && REISSUE_REFUSALS.has(result.code);
        toast.failed(
          isRefusal ? result.message : "Could not issue a sign-in code. Try again.",
          isRefusal ? undefined : { retry: () => void reissue(member, fromPeek) },
        );
      }
      return;
    }
    if (result.accessCode) {
      toast.clearFailures();
      setTask({
        kind: "code",
        member: result.member,
        code: result.accessCode,
        returnTo: fromPeek ? { kind: "peek" } : { kind: "menu", memberId: member.memberId },
      });
    }
  }

  async function changeRole(member: MemberRow & { role: MemberRole }, role: MemberRole, fromPeek = false) {
    if (checking || !(await readyForRoleChange(member, { role, presets: [] }, fromPeek))) return;
    await saveRole(member, role, fromPeek);
  }

  async function saveRole(member: MemberRow & { role: MemberRole }, role: MemberRole, fromPeek = false, handed = "") {
    const result = await vm.changeRole(member.memberId, role);
    if (isFailure(result)) {
      if (!memberChanged(result, () => closeTask({ kind: "heading" }))) setRoleError(result.message);
      return;
    }
    toast.done(`${memberInSentence(member)} is now ${role === "operator" ? "an" : "a"} ${memberRoles[role].toLowerCase()}.${handed}`);
    closeTask(fromPeek ? { kind: "peek" } : { kind: "menu", memberId: member.memberId });
    if (member.memberId === access.memberId) onAccessChange();
  }

  async function changePresets(member: MemberRow, presets: MemberPreset[], fromPeek = false) {
    if (checking || !(await readyForRoleChange(member, { role: "operator", presets }, fromPeek))) return;
    await savePresets(member, presets, fromPeek);
  }

  async function savePresets(member: MemberRow, presets: readonly MemberPreset[], fromPeek = false, handed = "") {
    const result = await vm.changeRole(member.memberId, "operator", presets);
    if (isFailure(result)) {
      if (!memberChanged(result, () => closeTask({ kind: "heading" }))) setRoleError(result.message);
      return;
    }
    toast.done(`${memberInSentence(member)} now holds ${presetLabels(presets)}.${handed}`);
    closeTask(fromPeek ? { kind: "peek" } : { kind: "menu", memberId: member.memberId });
    if (member.memberId === access.memberId) onAccessChange();
  }

  async function deactivate(member: MemberRow, fromPeek = false, handed = "") {
    const result = await vm.deactivate(member.memberId);
    if (isFailure(result)) {
      if (memberChanged(result, () => closeTask({ kind: "heading" }))) return;
      if (result.message) setTask({ kind: "deactivate", member, error: result.message, fromPeek });
      return;
    }
    toast.done(`${memberInSentence(member)} was deactivated.${handed}`);
    closeTask(fromPeek ? { kind: "peek" } : nextMenuTarget(members ?? [], member.memberId));
  }

  async function add(input: Parameters<typeof vm.add>[0]) {
    const result = await vm.add(input);
    if (isFailure(result)) {
      if (!memberChanged(result, () => { setAdding(false); setFocusTarget({ kind: "add" }); }, () => void add(input))) setAddError(result.message);
      return;
    }
    setAdding(false);
    if ((vm.search || searchDraft.trim()) && !memberMatchesSearch(result.member, vm.search || searchDraft)) {
      clearSearch();
    }
    toast.done(`${memberInSentence(result.member)} was added.`);
    if (result.accessCode) {
      setTask({ kind: "code", member: result.member, code: result.accessCode, returnTo: { kind: "add" } });
    } else {
      setFocusTarget({ kind: "menu", memberId: result.member.memberId });
    }
  }

  if (vm.status === "unavailable") {
    return (
      <Page type="register" actions={null}>
        <PageFailure
          kind="denied"
          headingLevel={2}
          title="Members unavailable"
          description="Could not confirm that you have workspace administration here. An administrator of this workspace can grant it."
          action={<Button label="Recheck access" variant="secondary" onClick={() => onAccessChange()} />}
        />
      </Page>
    );
  }
  if (!vm.directory && vm.status === "loading") return <WorkspacePending view="members" />;
  if (!vm.directory) {
    return (
      <Page type="register">
        <PageFailure
          kind="load"
          headingLevel={2}
          title="Could not load members"
          isRetrying={vm.isFetching}
          onRetry={vm.retry}
        />
      </Page>
    );
  }
  const { directory } = vm;
  const count = directory.members.length;
  const peekIndex = activePeekId ? directory.members.findIndex((row) => row.memberId === activePeekId) : -1;
  const peekMember = peekIndex >= 0 ? (directory.members[peekIndex] ?? null) : null;
  const previousMember = peekIndex > 0 ? directory.members[peekIndex - 1] : undefined;
  const nextMember = peekIndex >= 0 && peekIndex < directory.members.length - 1
    ? directory.members[peekIndex + 1]
    : undefined;
  const isPaged = vm.page > 1 || vm.hasMore;
  const hasSearch = vm.shownSearch.length > 0;
  const noun = count === 1 ? "member" : "members";
  const countText = hasSearch
    ? isPaged
      ? `Showing ${count} matching ${noun}`
      : `${count} matching ${noun}`
    : isPaged
      ? `Showing ${count} ${noun}`
      : `${count} ${noun}`;
  const isEmptyWorkspace = Boolean(vm.current) && count === 0 && vm.page === 1 && !hasSearch && vm.search.length === 0;
  const notice = vm.status === "error" ? (
    <PageFailure
      kind="refresh"
      headingLevel={2}
      announcement="alert"
      title={
        vm.current
          ? "Could not refresh members"
          : vm.page > 1
            ? "Could not load that page of members"
            : vm.search.length > 0
              ? "Could not load matching members"
              : "Could not load members"
      }
      description={vm.loadedAt ? undefined : "Showing the last loaded list."}
      loadedAt={vm.loadedAt || undefined}
      isRetrying={vm.isFetching}
      onRetry={vm.retry}
    />
  ) : undefined;
  const pagination = isPaged ? (
    <Pagination
      variant="none"
      page={vm.page}
      hasMore={vm.hasMore}
      onChange={handlePageChange}
      isDisabled={!vm.settled}
      label="Member pages"
    />
  ) : undefined;
  const roleTask = task?.kind === "role" ? task : null;
  const presetsTask = task?.kind === "presets" ? task : null;
  const deactivateTask = task?.kind === "deactivate" ? task : null;
  const handoverTask = task?.kind === "handover" ? task : null;
  const codeTask = task?.kind === "code" ? task : null;
  const overlays = (
    <>
      <MemberPeek
        peekId={!adding && task === undefined ? activePeekId : null}
        member={peekMember}
        access={access}
        method={directory.signInMethod}
        onAction={act}
        onClose={closePeek}
        onPrevious={previousMember ? () => openPeek(previousMember.memberId, true) : undefined}
        onNext={nextMember ? () => openPeek(nextMember.memberId, true) : undefined}
        hasNavigation={directory.members.length > 1 && peekIndex >= 0}
      />
      <OverlayPresence value={adding}>
        <AddMemberDialog
          method={directory.signInMethod}
          busy={vm.busy}
          error={addError}
          onClose={() => { setAdding(false); setAddError(""); setFocusTarget({ kind: "add" }); }}
          onSubmit={(input) => void add(input)}
        />
      </OverlayPresence>
      <OverlayPresence value={roleTask}>
        {(active) => (
          <ChangeRoleDialog
            member={active.member}
            busy={vm.busy || checking}
            error={roleError}
            onClose={() => closeTask(active.fromPeek ? { kind: "peek" } : { kind: "menu", memberId: active.member.memberId })}
            onSubmit={(role) => void changeRole(active.member, role, active.fromPeek)}
          />
        )}
      </OverlayPresence>
      <OverlayPresence value={presetsTask}>
        {(active) => (
          <ChangePresetsDialog
            member={active.member}
            busy={vm.busy || checking}
            error={roleError}
            onClose={() => closeTask(active.fromPeek ? { kind: "peek" } : { kind: "menu", memberId: active.member.memberId })}
            onSubmit={(presets) => void changePresets(active.member, presets, active.fromPeek)}
          />
        )}
      </OverlayPresence>
      <OverlayPresence value={deactivateTask}>
        {(active) => (
          <ConfirmDialog
            onClose={() => closeTask(active.fromPeek ? { kind: "peek" } : { kind: "menu", memberId: active.member.memberId })}
            title={`Deactivate ${memberLabel(active.member)}?`}
            description={`${memberInSentence(active.member)} is signed out now. Their sign-in code, linked identity, review grants, audit engagement access and assignments end. Records they made stay attributed to them.`}
            error={active.error}
            actionLabel={active.error ? "Retry deactivation" : "Deactivate member"}
            isBusy={vm.busy}
            onConfirm={() => void deactivate(active.member, active.fromPeek)}
          />
        )}
      </OverlayPresence>
      <OverlayPresence value={handoverTask}>
        {(active) => (
          <HandoverDrawer
            key={`${active.member.memberId}:${active.purpose}`}
            access={access}
            member={active.member}
            purpose={active.purpose}
            groups={active.groups}
            busy={handover.busy || vm.busy || checking}
            error={active.error ?? (active.purpose === "role" ? roleError : "")}
            onClose={() => closeTask(active.fromPeek ? { kind: "peek" } : { kind: "menu", memberId: active.member.memberId })}
            onSubmit={(input) => void handOver(active, input)}
            onAuthFailure={onAccessChange}
          />
        )}
      </OverlayPresence>
      <OverlayPresence value={codeTask}>
        {(active) => (
          <OneTimeCodeDialog
            member={active.member}
            code={active.code}
            onClose={() => closeTask(active.returnTo)}
          />
        )}
      </OverlayPresence>
    </>
  );

  return (
    <Page type="register" notice={notice} overlays={overlays}>
      {isEmptyWorkspace ? (
        <EmptyState
          title="No members yet"
          headingLevel={2}
          description="Use Add member to give operators, reviewers, testers and participants access to this workspace."
        />
      ) : (
        <ContentStack as="section" aria-label="Workspace members">
          <FilterBar label="Filter members" count={countText}>
            <TextInput
              ref={searchInputRef}
              label="Search members"
              isLabelHidden
              placeholder="Search members"
              type="search"
              enterKeyHint="search"
              startIcon="search"
              hasClear
              value={searchDraft}
              onChange={handleSearchChange}
              onKeyDown={(event) => {
                if (event.key === "Enter") {
                  event.preventDefault();
                  cancelPendingSearch();
                  commitSearch(searchDraft);
                }
              }}
            />
          </FilterBar>
          {count > 0 ? (
            <MemberTable
              members={directory.members}
              method={directory.signInMethod}
              selfId={access.memberId}
              isFetching={vm.isFetching}
              pagination={pagination}
              activePeekId={activePeekId}
              peekHref={memberPeekHref}
              onOpenPeek={(member) => openPeek(member.memberId, activePeekId !== null)}
              onAction={act}
            />
          ) : vm.page > 1 ? (
            <>
              <EmptyState
                isCompact
                title="No members on this page"
                headingLevel={2}
                description="The list changed since this page was read. Return to the previous page to see the current members."
              />
              {pagination}
            </>
          ) : (
            <EmptyState
              isCompact
              title="No members match"
              headingLevel={2}
              description="Change or clear the search to see more members."
              actions={<Button label="Clear search" variant="secondary" onClick={clearSearch} />}
            />
          )}
        </ContentStack>
      )}
    </Page>
  );
}
