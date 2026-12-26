import { useTranslation } from "react-i18next";
import { formatInlineCount } from "../i18n/workspaceAdmin";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { EmptyState as OcEmptyState } from "../ui/states/EmptyState";
import { TextInput } from "@astryxdesign/core/TextInput";
import { VisuallyHidden } from "@astryxdesign/core/VisuallyHidden";
import { useQueryClient } from "@tanstack/react-query";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { accountSignInQuery } from "../password-sign-in/transport";
import { workspaceHref } from "../routes/paths";
import { EMAIL_MAX, REGISTER_PAGE_SIZE, SEARCH_DEBOUNCE_MS } from "../shared/limits";
import { useActionToast } from "../ui/feedback";
import { ContentStack, FilterBar, Page, PageFailure } from "../ui/layout";
import { ConfirmDialog } from "../ui/overlay/Dialogs";
import { focusAfterClosingModals, OverlayPresence } from "../ui/overlay/OverlayPresence";
import { Pager } from "../ui/states";
import type { NavigateSearchOptions } from "../workspace-session/useWorkspaceNavigation";
import { WorkspacePending } from "../WorkspaceFeedback";
import AddMemberDialog, { type BulkInvitation } from "./AddMemberDialog";
import BulkInviteResultsDialog, { type BulkInviteOutcome } from "./BulkInviteResultsDialog";
import { bulkInvitationEmailFailureKey, sendInvitationEmail, useInvitationEmailAvailable } from "./invitationEmail";
import ChangeEmailDialog from "./ChangeEmailDialog";
import ChangePresetsDialog from "./ChangePresetsDialog";
import ChangeRoleDialog from "./ChangeRoleDialog";
import HandoverDrawer, { type HandoverInput, type HandoverPurpose, type HandoverWaiting } from "./HandoverDrawer";
import { memberInSentence, memberLabel, otherWorkSentence } from "./memberText";
import { formatMemberPeekParam, parseMemberPeekParam } from "./links";
import { MemberPeek } from "./MemberPeek";
import MemberTable, { memberGroups, type MemberAction } from "./MemberTable";
import OneTimeCodeDialog from "./OneTimeCodeDialog";
import { isPendingInvitation } from "./signInLinkText";
import {
  presetLabels, type MemberChangeAfterHandover, type MemberPreset, type MemberRole, type MemberRow,
  type OneTimeCode, type OtherOwnedWork, type OwnedWork, type OwnedWorkGroup, type RoleChange,
} from "./transport";
import { useHandover } from "./useHandover";
import { isFailure, MEMBER_CHANGED, memberMatchesSearch, useMembers, type MutationFailure } from "./useMembers";
import { ADD_MEMBER_BUTTON_ID } from "../routes/createButtons";
import { PageUnavailable } from "../routes/ViewUnavailable";

const REISSUE_REFUSALS: ReadonlySet<string> = new Set(["member_has_more_rights", "sign_in_method_unavailable", "request_id_reused"]);
const NO_OWNERS: ReadonlySet<string> = new Set();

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

/** The groups a member has to hand over (none when the change can go ahead) and what else they own. */
type WorkToHandOver = { groups: OwnedWorkGroup[]; otherWork: OtherOwnedWork[] };

type Task =
  | { kind: "role"; member: MemberRow & { role: MemberRole }; fromPeek?: boolean }
  | { kind: "presets"; member: MemberRow; fromPeek?: boolean }
  | { kind: "email"; member: MemberRow; errorKey?: string; fromPeek?: boolean }
  | { kind: "deactivate"; member: MemberRow; otherWork: OtherOwnedWork[]; errorKey?: string; fromPeek?: boolean }
  | {
    kind: "handover";
    member: MemberRow;
    purpose: HandoverPurpose;
    groups: OwnedWorkGroup[];
    otherWork: OtherOwnedWork[];
    change?: RoleChange;
    /** New owners found deactivated when the handover was saved. */
    deactivatedOwners?: ReadonlySet<string>;
    /** What the last save moved and left when the deactivation or role change waited. */
    waiting?: HandoverWaiting;
    errorKey?: string;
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
  addRequested,
  onAddHandled,
  onNavigateSearch,
  onAccessChange,
}: {
  access: WorkspaceAccess;
  search?: string;
  addRequested: boolean;
  onAddHandled: () => void;
  onNavigateSearch?: (search: string, options?: NavigateSearchOptions) => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const { t } = useTranslation("workspace-admin");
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
  const queryClient = useQueryClient();
  const [adding, setAdding] = useState(false);
  const [addErrorKey, setAddErrorKey] = useState("");
  const [bulkProgress, setBulkProgress] = useState<{ done: number; total: number } | null>(null);
  const [bulkOutcomes, setBulkOutcomes] = useState<BulkInviteOutcome[] | null>(null);
  const emailAvailable = useInvitationEmailAvailable(access, adding);
  const [task, setTask] = useState<Task>();
  const [roleErrorKey, setRoleErrorKey] = useState("");
  const roleError = roleErrorKey ? t(roleErrorKey) : "";
  const [focusTarget, setFocusTarget] = useState<FocusTarget>();
  const [searchDraft, setSearchDraft] = useState(urlSearch);
  const lastCommittedQRef = useRef(urlSearch);
  const urlSearchRef = useRef(urlSearch);
  urlSearchRef.current = urlSearch;
  const activeSearchRef = useRef(activeSearch);
  activeSearchRef.current = activeSearch;
  const onNavigateSearchRef = useRef(onNavigateSearch);
  onNavigateSearchRef.current = onNavigateSearch;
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
    if (!addRequested) return;
    onAddHandled();
    toast.clearFailures();
    setAddErrorKey("");
    setAdding(true);
  }, [addRequested, onAddHandled]);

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
    setRoleErrorKey("");
    setFocusTarget(target);
  }

  function act(member: MemberRow, action: MemberAction, fromPeek = false) {
    if (action !== "code") toast.clearFailures();
    if (action === "role" && member.role) setTask({ kind: "role", member: { ...member, role: member.role }, fromPeek });
    else if (action === "presets") setTask({ kind: "presets", member, fromPeek });
    else if (action === "email") setTask({ kind: "email", member, fromPeek });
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
    toast.failed(t(result.messageKey), { retry });
    return true;
  }

  /**
   * Reads the work the member owns before a deactivation or a role change: the groups to hand over and what else they
   * own, or a failure whose message the caller shows.
   */
  async function workToHandOver(member: MemberRow, change: RoleChange | null): Promise<WorkToHandOver | MutationFailure> {
    setChecking(true);
    try {
      const work: OwnedWork | MutationFailure | null = await handover.readOwnedWork(member.memberId, change);
      if (work === null) return { messageKey: "" };
      if ("messageKey" in work) return work;
      const groups = work.groups.filter((group) => group.total > 0 && (change === null || !group.memberMayOwn));
      return { groups, otherWork: work.otherWork };
    } finally {
      setChecking(false);
    }
  }

  async function startDeactivation(member: MemberRow, fromPeek = false) {
    if (checking) return;
    const work = await workToHandOver(member, null);
    if ("messageKey" in work) {
      if (work.messageKey) toast.failed(t(work.messageKey), { retry: () => void startDeactivation(member, fromPeek) });
      return;
    }
    setTask(work.groups.length > 0
      ? { kind: "handover", member, purpose: "deactivate", ...work, fromPeek }
      : { kind: "deactivate", member, otherWork: work.otherWork, fromPeek });
  }

  /** Whether the role change can be saved now; otherwise the handover drawer opens first or the dialog shows why not. */
  async function readyForRoleChange(member: MemberRow, change: RoleChange, fromPeek: boolean): Promise<boolean> {
    const work = await workToHandOver(member, change);
    if ("messageKey" in work) {
      if (work.messageKey) setRoleErrorKey(work.messageKey);
      return false;
    }
    if (work.groups.length === 0) return true;
    setRoleErrorKey("");
    setTask({ kind: "handover", member, purpose: "role", ...work, change, fromPeek });
    return false;
  }

  /**
   * Hands the chosen work over and makes the deactivation or role change in the same request, so a refused change
   * moves nothing. With nothing chosen, the change goes ahead on its own.
   */
  async function handOver(active: Extract<Task, { kind: "handover" }>, input: HandoverInput) {
    const change = active.change;
    if (active.purpose === "role" && (!change || !active.member.role)) return;
    if (input.assignments.length === 0) {
      if (active.purpose === "deactivate") await deactivate(active.member, active.otherWork, active.fromPeek);
      else if (change && active.member.role) await saveChange({ ...active.member, role: active.member.role }, change, active.fromPeek);
      return;
    }
    const memberChange: MemberChangeAfterHandover = change
      ? { action: "change_role", role: change.role, ...(change.presets.length > 0 ? { presets: [...change.presets] } : {}) }
      : { action: "deactivate" };
    const result = await handover.handOver(active.member.memberId, { ...input, memberChange });
    if (isFailure(result)) {
      if (result.messageKey) setTask({ ...active, errorKey: result.messageKey });
      return;
    }
    if (result.member === null) {
      const fresh = await workToHandOver(active.member, change ?? null);
      const departed = new Set(result.skipped.filter((item) => item.reason === "owner_deactivated").map((item) => item.ownerMemberId));
      setTask({
        ...active,
        // No groups left means nothing is left to hand over; only a read that failed keeps the groups the drawer had.
        ...("messageKey" in fresh ? {} : fresh),
        deactivatedOwners: departed,
        waiting: { handedOver: result.handedOver, skipped: result.skipped },
        errorKey: undefined,
      });
      return;
    }
    vm.applyChange(result.member);
    const handedOver = result.handedOver.length;
    const handed = handedOver > 0
      ? t("members.handedOver", { count: handedOver, value: formatInlineCount(handedOver) })
      : "";
    if (active.purpose === "deactivate") {
      deactivated(active.member, active.fromPeek, handed);
    } else if (change) {
      changed(active.member, change, active.fromPeek, handed);
    }
  }

  async function reissue(member: MemberRow, fromPeek = false) {
    const result = await vm.reissue(member.memberId);
    if (isFailure(result)) {
      if (memberChanged(result, () => setFocusTarget({ kind: "heading" }))) return;
      if (result.messageKey) {
        const isRefusal = result.code !== undefined && REISSUE_REFUSALS.has(result.code);
        toast.failed(
          isRefusal ? t(result.messageKey) : t("members.issueFailed"),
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
    const change = { role, presets: [] };
    if (checking || !(await readyForRoleChange(member, change, fromPeek))) return;
    await saveChange(member, change, fromPeek);
  }

  async function changePresets(member: MemberRow, presets: MemberPreset[], fromPeek = false) {
    const change: RoleChange = { role: "operator", presets };
    if (checking || !(await readyForRoleChange(member, change, fromPeek))) return;
    await saveChange(member, change, fromPeek);
  }

  async function saveChange(member: MemberRow, change: RoleChange, fromPeek = false) {
    const result = await vm.changeRole(member.memberId, change.role, change.presets);
    if (isFailure(result)) {
      if (!memberChanged(result, () => closeTask({ kind: "heading" }))) setRoleErrorKey(result.messageKey);
      return;
    }
    changed(member, change, fromPeek);
  }

  function changed(member: MemberRow, change: RoleChange, fromPeek = false, handed = "") {
    const name = memberInSentence(member);
    // The server ends a custom role with the role or permissions it was given beside.
    const removed = member.customRoleName ? t("members.customRoleRemoved", { role: member.customRoleName }) : "";
    const effects = `${removed}${handed}`;
    toast.done(change.presets.length > 0
      ? t("members.newPermissionsToast", { name, presets: presetLabels(change.presets), handed: effects })
      : t(`members.roleChanged.${change.role}`, { name, handed: effects }));
    closeTask(fromPeek ? { kind: "peek" } : { kind: "menu", memberId: member.memberId });
    if (member.memberId === access.memberId) onAccessChange();
  }

  async function changeEmail(member: MemberRow, email: string, fromPeek = false) {
    const result = await vm.changeEmail(member.memberId, email);
    if (isFailure(result)) {
      if (memberChanged(result, () => closeTask({ kind: "heading" }))) return;
      if (result.messageKey) setTask({ kind: "email", member, errorKey: result.messageKey, fromPeek });
      return;
    }
    // Settings › Account and the shell's password notice read the member's own email.
    if (member.memberId === access.memberId) void queryClient.invalidateQueries({ queryKey: accountSignInQuery(access).queryKey, exact: true });
    toast.done(t("members.editEmail.saved", { name: memberInSentence(member) }));
    closeTask(fromPeek ? { kind: "peek" } : { kind: "menu", memberId: member.memberId });
  }

  async function deactivate(member: MemberRow, otherWork: OtherOwnedWork[], fromPeek = false) {
    const result = await vm.deactivate(member.memberId);
    if (isFailure(result)) {
      if (memberChanged(result, () => closeTask({ kind: "heading" }))) return;
      if (result.messageKey) setTask({ kind: "deactivate", member, otherWork, errorKey: result.messageKey, fromPeek });
      return;
    }
    deactivated(member, fromPeek);
  }

  function deactivated(member: MemberRow, fromPeek = false, handed = "") {
    toast.done(t(isPendingInvitation(member) ? "members.revoked" : "members.deactivatedToast", {
      name: memberInSentence(member), handed,
    }));
    closeTask(fromPeek ? { kind: "peek" } : nextMenuTarget(members ?? [], member.memberId));
  }

  async function add(input: Parameters<typeof vm.add>[0]) {
    const result = await vm.add(input);
    if (isFailure(result)) {
      if (!memberChanged(result, () => { setAdding(false); setFocusTarget({ kind: "add" }); }, () => void add(input))) setAddErrorKey(result.messageKey);
      return;
    }
    setAdding(false);
    if ((vm.search || searchDraft.trim()) && !memberMatchesSearch(result.member, vm.search || searchDraft)) {
      clearSearch();
    }
    toast.done(t("members.added", { name: memberInSentence(result.member) }));
    if (result.accessCode) {
      setTask({ kind: "code", member: result.member, code: result.accessCode, returnTo: { kind: "add" } });
    } else {
      setFocusTarget({ kind: "menu", memberId: result.member.memberId });
    }
  }

  /**
   * Adds several people one after another, each with their own request, and emails each their invitation where the
   * server can. A refusal of one person is listed and the rest go on; a lost session stops the run.
   */
  async function addMany({ people, role, presets }: BulkInvitation) {
    if (bulkProgress) return;
    setAddErrorKey("");
    const outcomes: BulkInviteOutcome[] = [];
    let stopped = false;
    for (const [index, person] of people.entries()) {
      if (stopped) {
        outcomes.push({ person, kind: "not_tried" });
        continue;
      }
      setBulkProgress({ done: index, total: people.length });
      const result = await vm.add({
        displayName: person.name, contactEmail: person.email, role,
        ...(role === "operator" ? { presets: [...presets] } : {}), oidcSubject: null,
      });
      if (isFailure(result)) {
        if (!result.messageKey) {
          stopped = true;
          outcomes.push({ person, kind: "not_tried" });
        } else {
          outcomes.push({ person, kind: "failed", messageKey: result.messageKey });
        }
        continue;
      }
      if (!result.accessCode) {
        outcomes.push({ person, kind: "added" });
        continue;
      }
      if (!emailAvailable) {
        outcomes.push({ person, kind: "link", code: result.accessCode });
        continue;
      }
      try {
        await sendInvitationEmail(result.accessCode.code);
        outcomes.push({ person, kind: "emailed" });
      } catch (error) {
        outcomes.push({ person, kind: "link", code: result.accessCode, emailFailureKey: bulkInvitationEmailFailureKey(error) });
      }
    }
    setBulkProgress(null);
    if ((vm.search || searchDraft.trim()) && outcomes.some((outcome) => outcome.kind !== "failed" && outcome.kind !== "not_tried")) {
      clearSearch();
    }
    if (outcomes.every((outcome) => outcome.kind === "not_tried")) return;
    setAdding(false);
    setBulkOutcomes(outcomes);
  }

  if (vm.status === "unavailable") {
    return (
      <Page type="register" actions={null}>
        <PageUnavailable />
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
          title={t("members.loadFailed")}
          isRetrying={vm.isFetching}
          onRetry={vm.retry}
        />
      </Page>
    );
  }
  const { directory } = vm;
  const count = directory.members.length;
  // The record's Previous and Next follow the list as it is drawn, group after group.
  const listed = memberGroups(directory.members).flatMap((group) => group.members);
  const peekIndex = activePeekId ? listed.findIndex((row) => row.memberId === activePeekId) : -1;
  const peekMember = peekIndex >= 0 ? (listed[peekIndex] ?? null) : null;
  const previousMember = peekIndex > 0 ? listed[peekIndex - 1] : undefined;
  const nextMember = peekIndex >= 0 && peekIndex < listed.length - 1
    ? listed[peekIndex + 1]
    : undefined;
  const isPaged = vm.page > 1 || vm.hasMore;
  const hasSearch = vm.shownSearch.length > 0;
  const countText = t(hasSearch ? "members.matching" : "members.count", { count, value: formatInlineCount(count) });
  // One group of every member already states the count in its heading; it stays for screen readers after a search.
  const repeatsGroup = !hasSearch && directory.totals !== null && Object.values(directory.totals).filter((total) => total > 0).length === 1;
  const isEmptyWorkspace = Boolean(vm.current) && count === 0 && vm.page === 1 && !hasSearch && vm.search.length === 0;
  const notice = vm.status === "error" ? (
    <PageFailure
      kind="refresh"
      headingLevel={2}
      announcement="alert"
      title={
        vm.current
          ? t("members.refreshFailed")
          : vm.page > 1
            ? t("members.pageFailed")
            : vm.search.length > 0
              ? t("members.matchingFailed")
              : t("members.loadFailed")
      }
      description={vm.loadedAt ? undefined : t("members.previousList")}
      loadedAt={vm.loadedAt || undefined}
      isRetrying={vm.isFetching}
      onRetry={vm.retry}
    />
  ) : undefined;
  const pagination = isPaged ? (
    <Pager
      page={vm.page}
      pageSize={REGISTER_PAGE_SIZE}
      itemCount={count}
      hasMore={vm.hasMore}
      onChange={handlePageChange}
      isDisabled={!vm.settled}
      label={t("members.pages")}
    />
  ) : undefined;
  const roleTask = task?.kind === "role" ? task : null;
  const presetsTask = task?.kind === "presets" ? task : null;
  const emailTask = task?.kind === "email" ? task : null;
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
          givable={directory.givablePresets}
          method={directory.signInMethod}
          busy={vm.busy || bulkProgress !== null}
          error={addErrorKey ? t(addErrorKey) : ""}
          progress={bulkProgress}
          onClose={() => { setAdding(false); setAddErrorKey(""); setFocusTarget({ kind: "add" }); }}
          onSubmit={(input) => void add(input)}
          onSubmitMany={(invitation) => void addMany(invitation)}
        />
      </OverlayPresence>
      <OverlayPresence value={bulkOutcomes}>
        {(outcomes) => (
          <BulkInviteResultsDialog outcomes={outcomes} onClose={() => { setBulkOutcomes(null); setFocusTarget({ kind: "add" }); }} />
        )}
      </OverlayPresence>
      <OverlayPresence value={roleTask}>
        {(active) => (
          <ChangeRoleDialog
            givable={directory.givablePresets}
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
            givable={directory.givablePresets}
            member={active.member}
            busy={vm.busy || checking}
            error={roleError}
            onClose={() => closeTask(active.fromPeek ? { kind: "peek" } : { kind: "menu", memberId: active.member.memberId })}
            onSubmit={(presets) => void changePresets(active.member, presets, active.fromPeek)}
          />
        )}
      </OverlayPresence>
      <OverlayPresence value={emailTask}>
        {(active) => (
          <ChangeEmailDialog
            access={access}
            member={active.member}
            isSelf={active.member.memberId === access.memberId}
            method={directory.signInMethod}
            busy={vm.busy}
            error={active.errorKey ? t(active.errorKey) : ""}
            onClose={() => closeTask(active.fromPeek ? { kind: "peek" } : { kind: "menu", memberId: active.member.memberId })}
            onSubmit={(email) => void changeEmail(active.member, email, active.fromPeek)}
          />
        )}
      </OverlayPresence>
      <OverlayPresence value={deactivateTask}>
        {(active) => (
          <ConfirmDialog
            cancelLabel={t("cancel")}
            onClose={() => closeTask(active.fromPeek ? { kind: "peek" } : { kind: "menu", memberId: active.member.memberId })}
            title={t(isPendingInvitation(active.member) ? "members.confirmRevoke" : "members.confirmDeactivate", {
              name: memberLabel(active.member),
            })}
            description={[
              t(isPendingInvitation(active.member) ? "members.revokeHint" : "members.deactivateHint", {
                name: memberInSentence(active.member),
              }),
              otherWorkSentence(active.otherWork),
            ].filter(Boolean).join(" ")}
            error={active.errorKey ? t(active.errorKey) : undefined}
            actionLabel={isPendingInvitation(active.member)
              ? active.errorKey ? t("members.retryRevoke") : t("members.revokeInvitation")
              : active.errorKey ? t("members.retryDeactivate") : t("members.deactivateMember")}
            isBusy={vm.busy}
            onConfirm={() => void deactivate(active.member, active.otherWork, active.fromPeek)}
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
            otherWork={active.otherWork}
            deactivatedOwners={active.deactivatedOwners ?? NO_OWNERS}
            waiting={active.waiting}
            busy={handover.busy || vm.busy || checking}
            error={active.errorKey ? t(active.errorKey) : active.purpose === "role" ? roleError : ""}
            onClose={() => closeTask(active.fromPeek ? { kind: "peek" } : { kind: "menu", memberId: active.member.memberId })}
            onSubmit={(input) => void handOver(active, input)}
            onAuthFailure={onAccessChange}
          />
        )}
      </OverlayPresence>
      <OverlayPresence value={codeTask}>
        {(active) => (
          <OneTimeCodeDialog
            access={access}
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
          title={t("members.empty")}
          headingLevel={2}
        />
      ) : (
        <ContentStack as="section" aria-label={t("members.workspaceMembers")}>
          <FilterBar label={t("members.filter")} count={repeatsGroup ? <VisuallyHidden role="status">{countText}</VisuallyHidden> : countText}>
            <TextInput
              ref={searchInputRef}
              label={t("members.search")}
              isLabelHidden
              placeholder={t("members.search")}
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
          {count > 0 && directory.totals ? (
            <MemberTable
              members={directory.members}
              totals={directory.totals}
              method={directory.signInMethod}
              access={access}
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
                title={t("members.emptyPage")}
                headingLevel={2}
                description={t("members.emptyPageHint")}
              />
              {pagination}
            </>
          ) : (
            <OcEmptyState variant="no-results"
              headingLevel={2}
              action={<Button label={t("members.clearSearch")} variant="secondary" onClick={clearSearch} />}>
              {t("members.noMatches")}
            </OcEmptyState>
          )}
        </ContentStack>
      )}
    </Page>
  );
}
