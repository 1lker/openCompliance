import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import type { ISODateString } from "@astryxdesign/core/Calendar";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { ListItem } from "@astryxdesign/core/List";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { MultiSelector } from "@astryxdesign/core/MultiSelector";
import { RadioList, RadioListItem } from "@astryxdesign/core/RadioList";
import { Selector } from "@astryxdesign/core/Selector";
import { Tab, TabList } from "@astryxdesign/core/TabList";
import { Text } from "@astryxdesign/core/Text";
import { TextArea } from "@astryxdesign/core/TextArea";
import { TextInput } from "@astryxdesign/core/TextInput";
import { Token } from "@astryxdesign/core/Token";
import { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { ControlApiError } from "../controls/transport";
import { isScopeFailure } from "../program-scope/useScopeRecords";
import { isAuthError } from "../shared/apiError";
import { REGISTER_PAGE_SIZE } from "../shared/limits";
import { createRequestId } from "../shared/requestId";
import { withRequestTimeout } from "../shared/timeouts";
import { DateField } from "../ui/DateField";
import { DateText } from "../ui/DateText";
import { useActionToast } from "../ui/feedback";
import {
  Actions,
  ContentStack,
  FilterBar,
  InlineFacts,
  ItemLines,
  PageFailure,
  Rows,
  TightStack,
  TokenList,
  useTabPanelIds,
} from "../ui/layout";
import { FormDialog } from "../ui/overlay/Dialogs";
import { stopUnlessDeferred } from "../ui/overlay/formAuthGuard";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { InfoDrawer } from "../ui/overlay/InfoDrawer";
import { focusAfterClosingModals, OverlayPresence } from "../ui/overlay/OverlayPresence";
import { PeekBlock } from "../ui/overlay/PeekBlock";
import { INACTIVE_PERSON_LABEL, Person } from "../ui/Person";
import { Pager } from "../ui/states";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { LifecycleText } from "../ui/status/LifecycleText";
import {
  addAudienceGroupMembers,
  createAudienceGroup,
  createAudiencePerson,
  createDirectoryExclusion,
  endDirectoryExclusion,
  listAudienceGroupsPage,
  listAudiencePeople,
  listDirectoryExclusionsPage,
  markAudiencePersonLeft,
  removeAudienceGroupMember,
  syncAudiencePeople,
  type PolicyAudienceGroup,
  type PolicyDirectoryExclusion,
  type PolicyDirectoryHrConflict,
  type PolicyDirectoryPerson,
} from "./transport";
import { useAudiencePeoplePicker } from "./useAudiencePeoplePicker";

type DirectoryTab = "groups" | "people" | "exclusions";

type ActiveDialog =
  | { kind: "new_group" }
  | { kind: "add_members"; group: PolicyAudienceGroup }
  | { kind: "new_person" }
  | { kind: "mark_left"; person: PolicyDirectoryPerson }
  | { kind: "new_exclusion" };

function todayUtcIso(): ISODateString {
  return new Date().toISOString().slice(0, 10) as ISODateString;
}

export default function AudienceDirectoryDrawer({
  access,
  policyId,
  policyTitle,
  isOpen,
  onClose,
  onChanged,
  onScopeError,
}: {
  access: WorkspaceAccess;
  /** The policy the directory is opened from; left out on the People page, where exclusions are workspace-wide. */
  policyId?: string;
  policyTitle?: string;
  isOpen: boolean;
  onClose: () => void;
  onChanged: () => void;
  onScopeError: (failure: unknown) => void;
}) {
  const toast = useActionToast();
  const [tab, setTab] = useState<DirectoryTab>("groups");
  const { tabId, panelId } = useTabPanelIds<DirectoryTab>();

  const [groups, setGroups] = useState<PolicyAudienceGroup[]>([]);
  const [groupsNextBefore, setGroupsNextBefore] = useState<string | null>(null);
  const [groupsPage, setGroupsPage] = useState(1);
  const [groupsCursors, setGroupsCursors] = useState<Array<string | null>>([null]);
  const [groupsLoading, setGroupsLoading] = useState(false);
  const [groupsHasLoaded, setGroupsHasLoaded] = useState(false);
  const [groupsError, setGroupsError] = useState("");

  const [people, setPeople] = useState<PolicyDirectoryPerson[]>([]);
  const [peopleNextBefore, setPeopleNextBefore] = useState<string | null>(null);
  const [peoplePage, setPeoplePage] = useState(1);
  const [peopleCursors, setPeopleCursors] = useState<Array<string | null>>([null]);
  const [peopleLoading, setPeopleLoading] = useState(false);
  const [peopleHasLoaded, setPeopleHasLoaded] = useState(false);
  const [peopleError, setPeopleError] = useState("");
  const [peopleQuery, setPeopleQuery] = useState("");
  const trimmedPeopleQuery = peopleQuery.trim();
  const peopleQueryRef = useRef(trimmedPeopleQuery);
  peopleQueryRef.current = trimmedPeopleQuery;

  const [exclusions, setExclusions] = useState<PolicyDirectoryExclusion[]>([]);
  const [exclusionsNextBefore, setExclusionsNextBefore] = useState<string | null>(null);
  const [exclusionsPage, setExclusionsPage] = useState(1);
  const [exclusionsCursors, setExclusionsCursors] = useState<Array<string | null>>([null]);
  const [exclusionsLoading, setExclusionsLoading] = useState(false);
  const [exclusionsHasLoaded, setExclusionsHasLoaded] = useState(false);
  const [exclusionsError, setExclusionsError] = useState("");

  const [actionBusy, setActionBusy] = useState(false);
  const [syncHrConflicts, setSyncHrConflicts] = useState<PolicyDirectoryHrConflict[]>([]);

  const [dialog, setDialog] = useState<ActiveDialog | null>(null);
  const [dialogError, setDialogError] = useState("");
  const [dialogSubmitting, setDialogSubmitting] = useState(false);

  // Sub-form field states (reset whenever a sub-form opens)
  const [groupName, setGroupName] = useState("");
  const [groupDescription, setGroupDescription] = useState("");
  const [pickedPersonIds, setPickedPersonIds] = useState<string[]>([]);

  const [personName, setPersonName] = useState("");
  const [personEmail, setPersonEmail] = useState("");
  const [personDepartment, setPersonDepartment] = useState("");
  const [personJoinedOn, setPersonJoinedOn] = useState<ISODateString | undefined>(undefined);
  const [personJoinedRejected, setPersonJoinedRejected] = useState(false);
  const initialPersonJoinedOnRef = useRef<ISODateString | undefined>(undefined);

  const [leftOn, setLeftOn] = useState<ISODateString | undefined>(todayUtcIso());
  const [leftOnRejected, setLeftOnRejected] = useState(false);
  const [leaveReason, setLeaveReason] = useState("");

  const [excludePersonId, setExcludePersonId] = useState<string | null>(null);
  const defaultExcludeScope = policyId ? "policy" : "workspace";
  const [excludeScope, setExcludeScope] = useState<"policy" | "workspace">(defaultExcludeScope);
  const [excludeReason, setExcludeReason] = useState("");

  const groupsAbortRef = useRef<AbortController | null>(null);
  const peopleAbortRef = useRef<AbortController | null>(null);
  const exclusionsAbortRef = useRef<AbortController | null>(null);
  const lastGroupsRequestRef = useRef<{
    before: string | null;
    targetPage: number;
    nextCursors: Array<string | null>;
  }>({ before: null, targetPage: 1, nextCursors: [null] });
  const lastPeopleRequestRef = useRef<{
    query: string;
    before: string | null;
    targetPage: number;
    nextCursors: Array<string | null>;
  }>({ query: "", before: null, targetPage: 1, nextCursors: [null] });
  const lastExclusionsRequestRef = useRef<{
    before: string | null;
    targetPage: number;
    nextCursors: Array<string | null>;
  }>({ before: null, targetPage: 1, nextCursors: [null] });
  const mutationAbortRef = useRef<AbortController | null>(null);
  const syncRequestIdRef = useRef<string | undefined>(undefined);
  const endExclusionRequestRef = useRef<{ key: string; id: string } | undefined>(undefined);
  const dialogRequestRef = useRef<{ key: string; id: string } | undefined>(undefined);
  const drawerOpenerRef = useRef<HTMLElement | null>(
    isOpen && typeof document !== "undefined" && document.activeElement instanceof HTMLElement
      ? document.activeElement
      : null,
  );
  const wasDrawerOpenRef = useRef(isOpen);
  const subOpenerRef = useRef<HTMLElement | null>(null);
  const hadDialogRef = useRef(false);
  const newGroupBtnRef = useRef<HTMLButtonElement | null>(null);
  const addPersonBtnRef = useRef<HTMLButtonElement | null>(null);
  const recordExclusionBtnRef = useRef<HTMLButtonElement | null>(null);
  const groupAddBtnsRef = useRef(new Map<string, HTMLElement>());
  const personMenuBtnsRef = useRef(new Map<string, HTMLElement>());
  const isOpenRef = useRef(isOpen);
  isOpenRef.current = isOpen;
  const dialogRef = useRef(dialog);
  dialogRef.current = dialog;
  const onCloseRef = useRef(onClose);
  onCloseRef.current = onClose;
  const onScopeErrorRef = useRef(onScopeError);
  onScopeErrorRef.current = onScopeError;

  const handlePickerScopeError = useCallback((failure: unknown) => {
    onScopeErrorRef.current(failure);
    onCloseRef.current();
  }, []);

  const subDialogUsesPeoplePicker =
    isOpen &&
    (dialog?.kind === "new_group" || dialog?.kind === "add_members" || dialog?.kind === "new_exclusion");

  const dialogPeoplePicker = useAudiencePeoplePicker({
    access,
    enabled: subDialogUsesPeoplePicker,
    activeOnly: true,
    onScopeError: handlePickerScopeError,
  });

  const loadGroupsPage = useCallback(
    (before: string | null = null, targetPage = 1, nextCursors: Array<string | null> = [null]) => {
      lastGroupsRequestRef.current = { before, targetPage, nextCursors: [...nextCursors] };
      groupsAbortRef.current?.abort();
      const controller = new AbortController();
      groupsAbortRef.current = controller;
      setGroupsLoading(true);
      setGroupsError("");

      void listAudienceGroupsPage(access, { before }, withRequestTimeout(controller.signal)).then(
        (page) => {
          if (controller.signal.aborted) return;
          setGroups(page.groups);
          setGroupsNextBefore(page.nextBefore);
          setGroupsPage(targetPage);
          setGroupsCursors(nextCursors.slice(0, targetPage));
          setGroupsHasLoaded(true);
          setGroupsLoading(false);
        },
        (failure: unknown) => {
          if (controller.signal.aborted) return;
          setGroupsLoading(false);
          if (isScopeFailure(failure)) {
            onScopeErrorRef.current(failure);
            onCloseRef.current();
            return;
          }
          setGroupsError("Could not load audience groups. Try again.");
        },
      );
    },
    [access],
  );

  const loadPeoplePage = useCallback(
    (query: string, before: string | null = null, targetPage = 1, nextCursors: Array<string | null> = [null]) => {
      lastPeopleRequestRef.current = { query, before, targetPage, nextCursors: [...nextCursors] };
      peopleAbortRef.current?.abort();
      const controller = new AbortController();
      peopleAbortRef.current = controller;
      setPeopleLoading(true);
      setPeopleError("");

      void listAudiencePeople(
        access,
        { q: query || undefined, before },
        withRequestTimeout(controller.signal),
      ).then(
        (page) => {
          if (controller.signal.aborted) return;
          setPeople(page.people);
          setPeopleNextBefore(page.nextBefore);
          setPeoplePage(targetPage);
          setPeopleCursors(nextCursors.slice(0, targetPage));
          setPeopleHasLoaded(true);
          setPeopleLoading(false);
        },
        (failure: unknown) => {
          if (controller.signal.aborted) return;
          setPeopleLoading(false);
          if (isScopeFailure(failure)) {
            onScopeErrorRef.current(failure);
            onCloseRef.current();
            return;
          }
          setPeopleError("Could not load directory people. Try again.");
        },
      );
    },
    [access],
  );

  const loadExclusionsPage = useCallback(
    (before: string | null = null, targetPage = 1, nextCursors: Array<string | null> = [null]) => {
      lastExclusionsRequestRef.current = { before, targetPage, nextCursors: [...nextCursors] };
      exclusionsAbortRef.current?.abort();
      const controller = new AbortController();
      exclusionsAbortRef.current = controller;
      setExclusionsLoading(true);
      setExclusionsError("");

      void listDirectoryExclusionsPage(access, { policyId, before }, withRequestTimeout(controller.signal)).then(
        (page) => {
          if (controller.signal.aborted) return;
          setExclusions(page.exclusions);
          setExclusionsNextBefore(page.nextBefore);
          setExclusionsPage(targetPage);
          setExclusionsCursors(nextCursors.slice(0, targetPage));
          setExclusionsHasLoaded(true);
          setExclusionsLoading(false);
        },
        (failure: unknown) => {
          if (controller.signal.aborted) return;
          setExclusionsLoading(false);
          if (isScopeFailure(failure)) {
            onScopeErrorRef.current(failure);
            onCloseRef.current();
            return;
          }
          setExclusionsError("Could not load directory exclusions. Try again.");
        },
      );
    },
    [access, policyId],
  );

  const reloadAll = useCallback(() => {
    loadGroupsPage(null, 1, [null]);
    loadPeoplePage(peopleQueryRef.current, null, 1, [null]);
    loadExclusionsPage(null, 1, [null]);
  }, [loadExclusionsPage, loadGroupsPage, loadPeoplePage]);

  useLayoutEffect(() => {
    if (isOpen && !wasDrawerOpenRef.current) {
      drawerOpenerRef.current = document.activeElement instanceof HTMLElement ? document.activeElement : null;
    } else if (!isOpen && wasDrawerOpenRef.current) {
      const opener = drawerOpenerRef.current;
      drawerOpenerRef.current = null;
      subOpenerRef.current = null;
      if (opener && opener.isConnected) {
        queueMicrotask(() => {
          if (opener.isConnected && (!document.activeElement || document.activeElement === document.body)) {
            opener.focus();
          }
        });
      }
    }
    wasDrawerOpenRef.current = isOpen;
  }, [isOpen]);

  useEffect(() => () => {
    groupsAbortRef.current?.abort();
    peopleAbortRef.current?.abort();
    exclusionsAbortRef.current?.abort();
    mutationAbortRef.current?.abort();
    mutationAbortRef.current = null;
    const opener = drawerOpenerRef.current;
    drawerOpenerRef.current = null;
    if (wasDrawerOpenRef.current && opener && opener.isConnected) {
      queueMicrotask(() => {
        if (opener.isConnected && (!document.activeElement || document.activeElement === document.body)) {
          opener.focus();
        }
      });
    }
  }, []);

  useEffect(() => {
    if (!isOpen) {
      groupsAbortRef.current?.abort();
      peopleAbortRef.current?.abort();
      exclusionsAbortRef.current?.abort();
      mutationAbortRef.current?.abort();
      mutationAbortRef.current = null;
      syncRequestIdRef.current = undefined;
      endExclusionRequestRef.current = undefined;
      dialogRequestRef.current = undefined;
      setActionBusy(false);
      setSyncHrConflicts([]);
      setDialogSubmitting(false);
      setDialog(null);
      setDialogError("");
      setPeopleQuery("");
      setGroupsHasLoaded(false);
      setGroupsPage(1);
      setGroupsCursors([null]);
      setGroupsNextBefore(null);
      setGroupsError("");
      setPeopleHasLoaded(false);
      setPeoplePage(1);
      setPeopleCursors([null]);
      setPeopleNextBefore(null);
      setPeopleError("");
      setExclusionsHasLoaded(false);
      setExclusionsPage(1);
      setExclusionsCursors([null]);
      setExclusionsNextBefore(null);
      setExclusionsError("");
      lastGroupsRequestRef.current = { before: null, targetPage: 1, nextCursors: [null] };
      lastPeopleRequestRef.current = { query: "", before: null, targetPage: 1, nextCursors: [null] };
      lastExclusionsRequestRef.current = { before: null, targetPage: 1, nextCursors: [null] };
      return undefined;
    }
    setGroupsHasLoaded(false);
    setExclusionsHasLoaded(false);
    loadGroupsPage(null, 1, [null]);
    loadExclusionsPage(null, 1, [null]);
    return () => {
      groupsAbortRef.current?.abort();
      exclusionsAbortRef.current?.abort();
    };
  }, [isOpen, loadExclusionsPage, loadGroupsPage]);

  useEffect(() => {
    if (!isOpen) return undefined;
    setPeoplePage(1);
    setPeopleCursors([null]);
    setPeopleNextBefore(null);
    loadPeoplePage(trimmedPeopleQuery, null, 1, [null]);
    return () => peopleAbortRef.current?.abort();
  }, [isOpen, loadPeoplePage, trimmedPeopleQuery]);

  useEffect(() => {
    const hadDialog = hadDialogRef.current;
    hadDialogRef.current = dialog !== null;
    if (!hadDialog || dialog !== null || !isOpen) return;
    const target = subOpenerRef.current;
    subOpenerRef.current = null;
    const tabFallbackBtn =
      tab === "groups"
        ? newGroupBtnRef
        : tab === "people"
          ? addPersonBtnRef
          : recordExclusionBtnRef;
    return focusAfterClosingModals(() => {
      if (!isOpenRef.current || dialogRef.current !== null) return null;
      return target?.isConnected ? target : tabFallbackBtn.current;
    });
  }, [dialog, isOpen, tab]);

  function goToGroupsPage(target: number) {
    if (groupsLoading || target < 1 || target === groupsPage) return;
    if (target === 1) {
      loadGroupsPage(null, 1, [null]);
      return;
    }
    if (target <= groupsCursors.length) {
      loadGroupsPage(groupsCursors[target - 1] ?? null, target, groupsCursors.slice(0, target));
      return;
    }
    if (target === groupsPage + 1 && groupsNextBefore) {
      const nextCursors = [...groupsCursors.slice(0, target - 1), groupsNextBefore];
      loadGroupsPage(groupsNextBefore, target, nextCursors);
    }
  }

  function goToPeoplePage(target: number) {
    if (peopleLoading || target < 1 || target === peoplePage) return;
    if (target === 1) {
      loadPeoplePage(trimmedPeopleQuery, null, 1, [null]);
      return;
    }
    if (target <= peopleCursors.length) {
      loadPeoplePage(trimmedPeopleQuery, peopleCursors[target - 1] ?? null, target, peopleCursors.slice(0, target));
      return;
    }
    if (target === peoplePage + 1 && peopleNextBefore) {
      const nextCursors = [...peopleCursors.slice(0, target - 1), peopleNextBefore];
      loadPeoplePage(trimmedPeopleQuery, peopleNextBefore, target, nextCursors);
    }
  }

  function goToExclusionsPage(target: number) {
    if (exclusionsLoading || target < 1 || target === exclusionsPage) return;
    if (target === 1) {
      loadExclusionsPage(null, 1, [null]);
      return;
    }
    if (target <= exclusionsCursors.length) {
      loadExclusionsPage(exclusionsCursors[target - 1] ?? null, target, exclusionsCursors.slice(0, target));
      return;
    }
    if (target === exclusionsPage + 1 && exclusionsNextBefore) {
      const nextCursors = [...exclusionsCursors.slice(0, target - 1), exclusionsNextBefore];
      loadExclusionsPage(exclusionsNextBefore, target, nextCursors);
    }
  }

  const newGroupPeopleOptions = useMemo(() => {
    const options: Array<{ value: string; label: string }> = [];
    const seen = new Set<string>();
    for (const person of dialogPeoplePicker.people) {
      seen.add(person.id);
      options.push({
        value: person.id,
        label: person.email ? `${person.displayName} (${person.email})` : person.displayName,
      });
    }
    for (const personId of pickedPersonIds) {
      if (seen.has(personId)) continue;
      seen.add(personId);
      const known = dialogPeoplePicker.knownById.get(personId);
      options.push({
        value: personId,
        label: known
          ? (known.email ? `${known.displayName} (${known.email})` : known.displayName)
          : `Person ${personId}`,
      });
    }
    return options;
  }, [dialogPeoplePicker.knownById, dialogPeoplePicker.people, pickedPersonIds]);

  const exclusionPeopleOptions = useMemo(() => {
    const options: Array<{ value: string; label: string }> = [];
    const seen = new Set<string>();
    for (const person of dialogPeoplePicker.people) {
      seen.add(person.id);
      options.push({
        value: person.id,
        label: person.email ? `${person.displayName} (${person.email})` : person.displayName,
      });
    }
    if (excludePersonId && !seen.has(excludePersonId)) {
      const known = dialogPeoplePicker.knownById.get(excludePersonId);
      options.push({
        value: excludePersonId,
        label: known
          ? (known.email ? `${known.displayName} (${known.email})` : known.displayName)
          : `Person ${excludePersonId}`,
      });
    }
    return options;
  }, [dialogPeoplePicker.knownById, dialogPeoplePicker.people, excludePersonId]);

  const addMemberCandidates = useMemo(() => {
    if (dialog?.kind !== "add_members") return [];
    const existing = new Set(dialog.group.members.map((member) => member.personId));
    const options: Array<{ value: string; label: string }> = [];
    const seen = new Set<string>();
    for (const person of dialogPeoplePicker.people) {
      if (existing.has(person.id)) continue;
      seen.add(person.id);
      options.push({
        value: person.id,
        label: person.email ? `${person.displayName} (${person.email})` : person.displayName,
      });
    }
    for (const personId of pickedPersonIds) {
      if (seen.has(personId) || existing.has(personId)) continue;
      seen.add(personId);
      const known = dialogPeoplePicker.knownById.get(personId);
      options.push({
        value: personId,
        label: known
          ? (known.email ? `${known.displayName} (${known.email})` : known.displayName)
          : `Person ${personId}`,
      });
    }
    return options;
  }, [dialog, dialogPeoplePicker.knownById, dialogPeoplePicker.people, pickedPersonIds]);

  const showDialogPeopleSearch =
    dialogPeoplePicker.hasMultiplePages || dialogPeoplePicker.hasMore || dialogPeoplePicker.searchQuery.length > 0;

  function closeDialog() {
    if (dialogSubmitting) return;
    dialogRequestRef.current = undefined;
    setDialog(null);
    setDialogError("");
  }

  function openNewGroup() {
    subOpenerRef.current = newGroupBtnRef.current;
    dialogRequestRef.current = undefined;
    setGroupName("");
    setGroupDescription("");
    setPickedPersonIds([]);
    setDialogError("");
    setDialog({ kind: "new_group" });
  }

  function openAddMembers(group: PolicyAudienceGroup) {
    subOpenerRef.current = groupAddBtnsRef.current.get(group.id) ?? newGroupBtnRef.current;
    dialogRequestRef.current = undefined;
    setPickedPersonIds([]);
    setDialogError("");
    setDialog({ kind: "add_members", group });
  }

  function openNewPerson() {
    const initialJoined = todayUtcIso();
    subOpenerRef.current = addPersonBtnRef.current;
    dialogRequestRef.current = undefined;
    initialPersonJoinedOnRef.current = initialJoined;
    setPersonName("");
    setPersonEmail("");
    setPersonDepartment("");
    setPersonJoinedOn(initialJoined);
    setPersonJoinedRejected(false);
    setDialogError("");
    setDialog({ kind: "new_person" });
  }

  function openMarkLeft(person: PolicyDirectoryPerson) {
    subOpenerRef.current = personMenuBtnsRef.current.get(person.id) ?? addPersonBtnRef.current;
    dialogRequestRef.current = undefined;
    setLeftOn(todayUtcIso());
    setLeftOnRejected(false);
    setLeaveReason("");
    setDialogError("");
    setDialog({ kind: "mark_left", person });
  }

  function openNewExclusion() {
    subOpenerRef.current = recordExclusionBtnRef.current;
    dialogRequestRef.current = undefined;
    setExcludePersonId(null);
    setExcludeScope(defaultExcludeScope);
    setExcludeReason("");
    setDialogError("");
    setDialog({ kind: "new_exclusion" });
  }

  async function handleSync() {
    if (actionBusy) return;
    const requestId = (syncRequestIdRef.current ??= createRequestId());
    const controller = new AbortController();
    mutationAbortRef.current = controller;
    setActionBusy(true);
    try {
      const result = await syncAudiencePeople(access, requestId, withRequestTimeout(controller.signal));
      if (controller.signal.aborted) return;
      syncRequestIdRef.current = undefined;
      setSyncHrConflicts(result.hrConflicts);
      const conflictSuffix =
        result.hrConflictCount > 0
          ? ` ${result.hrConflictCount} HR ${result.hrConflictCount === 1 ? "conflict" : "conflicts"} skipped.`
          : "";
      toast.done(
        `Synced directory: ${result.addedCount} added, ${result.updatedCount} updated, ${result.joinersPropagatedCount} joiners propagated, ${result.leaversClosedCount} leavers closed.${conflictSuffix}`,
      );
      reloadAll();
      onChanged();
    } catch (failure: unknown) {
      if (controller.signal.aborted) return;
      if (isScopeFailure(failure)) {
        onScopeErrorRef.current(failure);
        onCloseRef.current();
        return;
      }
      const code = failure instanceof ControlApiError ? failure.code : undefined;
      if (code === "request_id_reused") {
        syncRequestIdRef.current = undefined;
        toast.failed("This sync request conflicted with a prior attempt. Try again.");
      } else {
        toast.failed("Could not sync workspace members and HR directory.");
      }
    } finally {
      if (mutationAbortRef.current === controller) mutationAbortRef.current = null;
      if (!controller.signal.aborted) setActionBusy(false);
    }
  }

  async function handleRemoveGroupMember(group: PolicyAudienceGroup, personId: string, displayName: string) {
    if (actionBusy) return;
    const controller = new AbortController();
    mutationAbortRef.current = controller;
    setActionBusy(true);
    try {
      await removeAudienceGroupMember(access, group.id, personId, withRequestTimeout(controller.signal));
      if (controller.signal.aborted) return;
      toast.done(`Removed ${displayName} from ${group.name}.`);
      reloadAll();
      onChanged();
    } catch (failure: unknown) {
      if (controller.signal.aborted) return;
      if (isScopeFailure(failure)) {
        onScopeErrorRef.current(failure);
        onCloseRef.current();
        return;
      }
      toast.failed(`Could not remove ${displayName} from ${group.name}.`);
    } finally {
      if (mutationAbortRef.current === controller) mutationAbortRef.current = null;
      if (!controller.signal.aborted) setActionBusy(false);
    }
  }

  async function handleEndExclusion(exclusion: PolicyDirectoryExclusion) {
    if (actionBusy) return;
    const key = exclusion.id;
    if (endExclusionRequestRef.current?.key !== key) {
      endExclusionRequestRef.current = { key, id: createRequestId() };
    }
    const { id: requestId } = endExclusionRequestRef.current;
    const controller = new AbortController();
    mutationAbortRef.current = controller;
    setActionBusy(true);
    try {
      const result = await endDirectoryExclusion(access, exclusion.id, requestId, withRequestTimeout(controller.signal));
      if (controller.signal.aborted) return;
      endExclusionRequestRef.current = undefined;
      toast.done(
        result.affectedRecipientsCount > 0
          ? `Ended exclusion for ${exclusion.personDisplayName} and reopened ${result.affectedRecipientsCount} open ${result.affectedRecipientsCount === 1 ? "entry" : "entries"}.`
          : `Ended exclusion for ${exclusion.personDisplayName}.`,
      );
      reloadAll();
      onChanged();
    } catch (failure: unknown) {
      if (controller.signal.aborted) return;
      if (isScopeFailure(failure)) {
        onScopeErrorRef.current(failure);
        onCloseRef.current();
        return;
      }
      const code = failure instanceof ControlApiError ? failure.code : undefined;
      if (code === "request_id_reused") {
        endExclusionRequestRef.current = undefined;
        toast.failed(`This request conflicted with a prior attempt to end exclusion for ${exclusion.personDisplayName}. Try again.`);
      } else {
        toast.failed(`Could not end exclusion for ${exclusion.personDisplayName}.`);
      }
    } finally {
      if (mutationAbortRef.current === controller) mutationAbortRef.current = null;
      if (!controller.signal.aborted) setActionBusy(false);
    }
  }

  function dialogRequestId(payloadKey: string): string {
    if (dialogRequestRef.current?.key !== payloadKey) {
      dialogRequestRef.current = { key: payloadKey, id: createRequestId() };
    }
    return dialogRequestRef.current.id;
  }

  async function submitDialog() {
    if (!dialog || dialogSubmitting) return;
    if (dialog.kind === "new_person" && personJoinedRejected) return;
    if (dialog.kind === "mark_left" && (leftOnRejected || (leftOn && leftOn > todayUtcIso()))) return;
    const controller = new AbortController();
    mutationAbortRef.current = controller;
    setDialogSubmitting(true);
    setDialogError("");
    try {
      if (dialog.kind === "new_group") {
        const trimmedName = groupName.trim();
        const trimmedDesc = groupDescription.trim();
        const input = {
          name: trimmedName,
          description: trimmedDesc || null,
          personIds: pickedPersonIds,
        };
        const requestId = dialogRequestId(JSON.stringify(["new_group", input]));
        await createAudienceGroup(access, input, requestId, withRequestTimeout(controller.signal));
        if (controller.signal.aborted) return;
        toast.done(`Created group ${trimmedName}.`);
      } else if (dialog.kind === "add_members") {
        const input = { personIds: pickedPersonIds };
        const requestId = dialogRequestId(JSON.stringify(["add_members", dialog.group.id, input]));
        const res = await addAudienceGroupMembers(
          access,
          dialog.group.id,
          input,
          requestId,
          withRequestTimeout(controller.signal),
        );
        if (controller.signal.aborted) return;
        toast.done(
          res.propagatedRoundsCount > 0
            ? `Added ${res.addedCount} ${res.addedCount === 1 ? "member" : "members"} to ${dialog.group.name} and propagated to ${res.propagatedRoundsCount} open ${res.propagatedRoundsCount === 1 ? "round" : "rounds"}.`
            : `Added ${res.addedCount} ${res.addedCount === 1 ? "member" : "members"} to ${dialog.group.name}.`,
        );
      } else if (dialog.kind === "new_person") {
        const trimmedName = personName.trim();
        const input = {
          displayName: trimmedName,
          email: personEmail.trim() || null,
          department: personDepartment.trim() || null,
          joinedOn: personJoinedOn ?? null,
        };
        const requestId = dialogRequestId(JSON.stringify(["new_person", input]));
        await createAudiencePerson(access, input, requestId, withRequestTimeout(controller.signal));
        if (controller.signal.aborted) return;
        toast.done(`Added ${trimmedName} to the audience directory.`);
      } else if (dialog.kind === "mark_left") {
        const input = {
          leftOn: leftOn ?? null,
          reason: leaveReason.trim() || null,
        };
        const requestId = dialogRequestId(JSON.stringify(["mark_left", dialog.person.id, input]));
        const res = await markAudiencePersonLeft(
          access,
          dialog.person.id,
          input,
          requestId,
          withRequestTimeout(controller.signal),
        );
        if (controller.signal.aborted) return;
        toast.done(
          res.closedRecipientsCount > 0
            ? `Marked ${dialog.person.displayName} as left and closed ${res.closedRecipientsCount} pending ${res.closedRecipientsCount === 1 ? "entry" : "entries"} as not required.`
            : `Marked ${dialog.person.displayName} as left.`,
        );
      } else if (dialog.kind === "new_exclusion" && excludePersonId) {
        const input = {
          personId: excludePersonId,
          policyId: excludeScope === "policy" && policyId ? policyId : null,
          reason: excludeReason.trim(),
        };
        const requestId = dialogRequestId(JSON.stringify(["new_exclusion", input]));
        const res = await createDirectoryExclusion(access, input, requestId, withRequestTimeout(controller.signal));
        if (controller.signal.aborted) return;
        toast.done(
          res.affectedRecipientsCount > 0
            ? `Recorded exclusion and updated ${res.affectedRecipientsCount} open ${res.affectedRecipientsCount === 1 ? "entry" : "entries"}.`
            : "Recorded exclusion.",
        );
      }
      dialogRequestRef.current = undefined;
      setDialogSubmitting(false);
      setDialog(null);
      reloadAll();
      onChanged();
    } catch (failure: unknown) {
      if (controller.signal.aborted) return;
      setDialogSubmitting(false);
      if (isScopeFailure(failure)) {
        onScopeErrorRef.current(failure);
        // A refused save in New audience group, Add directory person or Record exclusion stays in that drawer with
        // what was typed while the drawer holds the refusal.
        if (isAuthError(failure)) stopUnlessDeferred(() => onCloseRef.current());
        else onCloseRef.current();
        return;
      }
      const code = failure instanceof ControlApiError ? failure.code : undefined;
      if (code === "policy_audience_group_exists") {
        setDialogError("An active audience group with this name already exists.");
      } else if (code === "policy_exclusion_already_active") {
        setDialogError("This person already has an active exclusion for the chosen scope.");
      } else if (code === "request_id_reused") {
        dialogRequestRef.current = undefined;
        setDialogError("This request conflicted with a prior submission. Review your entries and try again.");
      } else {
        setDialogError("Could not save changes. Check the entered values and try again.");
      }
    } finally {
      if (mutationAbortRef.current === controller) mutationAbortRef.current = null;
    }
  }

  const groupsTabLabel =
    groupsHasLoaded && groupsPage === 1 && groupsNextBefore === null ? `Groups (${groups.length})` : "Groups";
  const peopleTabLabel =
    peopleHasLoaded && peoplePage === 1 && peopleNextBefore === null && trimmedPeopleQuery === ""
      ? `People (${people.length})`
      : "People";
  const exclusionsTabLabel =
    exclusionsHasLoaded && exclusionsPage === 1 && exclusionsNextBefore === null
      ? `Exclusions (${exclusions.filter((e) => e.active).length})`
      : "Exclusions";

  const peopleCountText =
    peopleError || (!peopleHasLoaded && peopleLoading)
      ? undefined
      : `${people.length} ${people.length === 1 ? "person" : "people"}`;

  return (
    <>
      <InfoDrawer
        title={policyTitle ? "Audience directory & exclusions" : "Groups, people & exclusions"}
        subtitle={policyTitle
          ? `Workspace groups, people, and exclusions for ${policyTitle}`
          : "The workspace directory that policies and trainings are assigned from"}
        isOpen={isOpen && dialog === null}
        onClose={onClose}
        isBusy={actionBusy}
        wholeTimes
      >
        <PeekBlock>
          <Text color="secondary">
            Manage reusable audience groups, directory staff, leavers, and documented exclusions. Adding someone to a
            targeted group adds them to open rounds with their own due date.
          </Text>

          <TabList
            role="tablist"
            value={tab}
            onChange={(value) => setTab(value as DirectoryTab)}
            aria-label="Audience directory sections"
          >
            <Tab id={tabId("groups")} panelId={panelId("groups")} value="groups" label={groupsTabLabel} />
            <Tab id={tabId("people")} panelId={panelId("people")} value="people" label={peopleTabLabel} />
            <Tab id={tabId("exclusions")} panelId={panelId("exclusions")} value="exclusions" label={exclusionsTabLabel} />
          </TabList>
        </PeekBlock>

        <PeekBlock>
          {tab === "groups" && (
            <ContentStack id={panelId("groups")} role="tabpanel" aria-labelledby={tabId("groups")}>
              {groupsError && (
                <PageFailure
                  kind="load"
                  title={groupsError}
                  onRetry={() => {
                    const last = lastGroupsRequestRef.current;
                    loadGroupsPage(last.before, last.targetPage, last.nextCursors);
                  }}
                />
              )}

              {groupsLoading && !groupsHasLoaded && !groupsError && (
                <RegionSkeleton label="Loading audience groups" rows={3} />
              )}

              {!(groupsLoading && !groupsHasLoaded) && !groupsError && (
                <>
                  <Actions stretchBelow="narrow">
                    <Button
                      ref={newGroupBtnRef}
                      label="New group"
                      variant="secondary"
                      isDisabled={actionBusy}
                      onClick={openNewGroup}
                    />
                  </Actions>
                  {groups.length === 0 ? (
                    <EmptyState
                      isCompact
                      headingLevel={3}
                      title="No audience groups yet"
                      description="Create a group to target a team or department across policies and automatically include future joiners."
                    />
                  ) : (
                    <Rows aria-label="Audience groups">
                      {groups.map((group) => {
                        const activeMembers = group.members.filter((member) => member.active);
                        const inactiveMembers = group.members.filter((member) => !member.active);
                        return (
                          <ListItem
                            key={group.id}
                            align="start"
                            label={
                              <TightStack>
                                <Text weight="semibold">{group.name}</Text>
                                <Text type="supporting" color="secondary" hasTabularNumbers>
                                  {group.memberCount} active {group.memberCount === 1 ? "member" : "members"}
                                  {group.description ? ` · ${group.description}` : ""}
                                </Text>
                              </TightStack>
                            }
                            endContent={
                              <Button
                                ref={(element) => {
                                  if (element) groupAddBtnsRef.current.set(group.id, element);
                                  else groupAddBtnsRef.current.delete(group.id);
                                }}
                                label="Add members"
                                variant="ghost"
                                isDisabled={actionBusy}
                                onClick={() => openAddMembers(group)}
                              />
                            }
                            description={
                              <TightStack>
                                {activeMembers.length > 0 ? (
                                  <TokenList aria-label={`Active members of ${group.name}`}>
                                    {activeMembers.map((member) => (
                                      <Token
                                        key={member.personId}
                                        label={member.displayName}
                                        isDisabled={actionBusy}
                                        onRemove={() =>
                                          void handleRemoveGroupMember(group, member.personId, member.displayName)
                                        }
                                      />
                                    ))}
                                  </TokenList>
                                ) : (
                                  <Text color="secondary">No active members in this group.</Text>
                                )}
                                {inactiveMembers.length > 0 && (
                                  <TokenList aria-label={`Former members of ${group.name}`}>
                                    {inactiveMembers.map((member) => (
                                      <Token
                                        key={member.personId}
                                        label={`${member.displayName} · ${INACTIVE_PERSON_LABEL}`}
                                        isDisabled={actionBusy}
                                        onRemove={() =>
                                          void handleRemoveGroupMember(group, member.personId, member.displayName)
                                        }
                                      />
                                    ))}
                                  </TokenList>
                                )}
                              </TightStack>
                            }
                          />
                        );
                      })}
                    </Rows>
                  )}
                  {(groupsPage > 1 || groupsNextBefore !== null) && (
                    <Pager
                      label="Audience group pages"
                      page={groupsPage}
                      pageSize={REGISTER_PAGE_SIZE}
                      itemCount={groups.length}
                      hasMore={groupsNextBefore !== null}
                      isDisabled={groupsLoading}
                      onChange={goToGroupsPage}
                    />
                  )}
                </>
              )}
            </ContentStack>
          )}

          {tab === "people" && (
            <ContentStack id={panelId("people")} role="tabpanel" aria-labelledby={tabId("people")}>
              <Actions stretchBelow="narrow">
                <Button
                  ref={addPersonBtnRef}
                  label="Add person"
                  variant="secondary"
                  isDisabled={actionBusy}
                  onClick={openNewPerson}
                />
                <Button
                  label="Sync members & HR"
                  variant="secondary"
                  isLoading={actionBusy}
                  onClick={() => void handleSync()}
                />
              </Actions>
              <FilterBar label="Filter directory people" count={peopleCountText}>
                <TextInput
                  label="Search people"
                  isLabelHidden
                  type="search"
                  startIcon="search"
                  placeholder="Search by name, email, or department"
                  value={peopleQuery}
                  isDisabled={actionBusy}
                  onChange={setPeopleQuery}
                />
              </FilterBar>
              {syncHrConflicts.length > 0 && (
                <Banner
                  status="warning"
                  role="status"
                  collapsible={false}
                  isDismissable
                  onDismiss={() => setSyncHrConflicts([])}
                  title={`${syncHrConflicts.length} HR ${syncHrConflicts.length === 1 ? "conflict was" : "conflicts were"} skipped during sync`}
                  description={(
                    <TightStack>
                      {syncHrConflicts.slice(0, 5).map((conflict) => (
                        <Text key={`${conflict.workEmail}:${conflict.kind}`} type="supporting">
                          {conflict.workEmail}: {conflict.detail}
                        </Text>
                      ))}
                      {syncHrConflicts.length > 5 && (
                        <Text type="supporting">
                          {syncHrConflicts.length - 5} more conflicting HR{" "}
                          {syncHrConflicts.length - 5 === 1 ? "record" : "records"} skipped.
                        </Text>
                      )}
                      <Text type="supporting">
                        Resolve the conflicting HR records and sync again.
                      </Text>
                    </TightStack>
                  )}
                />
              )}
              {peopleError && (
                <PageFailure
                  kind="load"
                  title={peopleError}
                  onRetry={() => {
                    const last = lastPeopleRequestRef.current;
                    loadPeoplePage(last.query, last.before, last.targetPage, last.nextCursors);
                  }}
                />
              )}
              {peopleLoading && !peopleHasLoaded && !peopleError && (
                <RegionSkeleton label="Loading directory people" rows={3} />
              )}
              {!(peopleLoading && !peopleHasLoaded) && !peopleError && (
                <>
                  {people.length === 0 ? (
                    <EmptyState
                      isCompact
                      headingLevel={3}
                      title="No matching people"
                      description="Sync workspace members and HR or add a directory person to build your policy audience."
                    />
                  ) : (
                    <Rows aria-label="Directory people">
                      {people.map((person) => (
                        <ListItem
                          key={person.id}
                          align="start"
                          label={
                            <Person
                              person={{ id: person.memberId ?? person.id, displayName: person.displayName, active: person.active }}
                              secondary={[person.email, person.department]}
                            />
                          }
                          endContent={
                            person.active ? (
                              <MoreMenu
                                ref={(element) => {
                                  if (element) personMenuBtnsRef.current.set(person.id, element);
                                  else personMenuBtnsRef.current.delete(person.id);
                                }}
                                label={`Actions for ${person.displayName}`}
                                alignment="end"
                                isDisabled={actionBusy}
                                items={[
                                  {
                                    label: "Mark left",
                                    variant: "destructive",
                                    onClick: () => openMarkLeft(person),
                                  },
                                ]}
                              />
                            ) : undefined
                          }
                          description={
                            <ItemLines>
                              <InlineFacts
                                items={[
                                  <LifecycleText
                                    key="state"
                                    kind="hr_person"
                                    state={person.active ? "active" : "leaver"}
                                    size="supporting"
                                  />,
                                  person.memberRole ? `Role: ${person.memberRole}` : "Directory only",
                                  person.leftOn ? (
                                    <>
                                      Left <DateText value={person.leftOn} />
                                    </>
                                  ) : person.groups.length > 0 ? (
                                    `Groups: ${person.groups.map((g) => g.name).join(", ")}`
                                  ) : (
                                    "No groups"
                                  ),
                                ]}
                              />
                              {person.activeWorkspaceExclusion && (
                                <Text type="supporting" color="secondary">
                                  Excluded across workspace: {person.activeWorkspaceExclusion.reason}
                                </Text>
                              )}
                            </ItemLines>
                          }
                        />
                      ))}
                    </Rows>
                  )}
                  {(peoplePage > 1 || peopleNextBefore !== null) && (
                    <Pager
                      label="Directory people pages"
                      page={peoplePage}
                      pageSize={REGISTER_PAGE_SIZE}
                      itemCount={people.length}
                      hasMore={peopleNextBefore !== null}
                      isDisabled={peopleLoading}
                      onChange={goToPeoplePage}
                    />
                  )}
                </>
              )}
            </ContentStack>
          )}

          {tab === "exclusions" && (
            <ContentStack id={panelId("exclusions")} role="tabpanel" aria-labelledby={tabId("exclusions")}>
              {exclusionsError && (
                <PageFailure
                  kind="load"
                  title={exclusionsError}
                  onRetry={() => {
                    const last = lastExclusionsRequestRef.current;
                    loadExclusionsPage(last.before, last.targetPage, last.nextCursors);
                  }}
                />
              )}

              {exclusionsLoading && !exclusionsHasLoaded && !exclusionsError && (
                <RegionSkeleton label="Loading directory exclusions" rows={3} />
              )}

              {!(exclusionsLoading && !exclusionsHasLoaded) && !exclusionsError && (
                <>
                  <Actions stretchBelow="narrow">
                    <Button
                      ref={recordExclusionBtnRef}
                      label="Record exclusion"
                      variant="secondary"
                      isDisabled={actionBusy}
                      onClick={openNewExclusion}
                    />
                  </Actions>
                  {exclusions.length === 0 ? (
                    <EmptyState
                      isCompact
                      headingLevel={3}
                      title="No exclusions recorded"
                      description="Excluded people remain visible on rosters with their reason and are omitted from overdue counts."
                    />
                  ) : (
                    <Rows aria-label="Directory exclusions">
                      {exclusions.map((exclusion) => (
                        <ListItem
                          key={exclusion.id}
                          align="start"
                          label={
                            <Person
                              person={{ id: exclusion.memberId ?? exclusion.personId, displayName: exclusion.personDisplayName }}
                              secondary={exclusion.policyTitle ? `Policy: ${exclusion.policyTitle}` : "All policies and trainings"}
                            />
                          }
                          endContent={
                            exclusion.active ? (
                              <Button
                                label="End exclusion"
                                variant="ghost"
                                isDisabled={actionBusy}
                                onClick={() => void handleEndExclusion(exclusion)}
                              />
                            ) : undefined
                          }
                          description={
                            <ItemLines
                              supporting={
                                <InlineFacts
                                  items={[
                                    exclusion.active ? (
                                      <LifecycleText
                                        key="state"
                                        kind="policy_acknowledgement"
                                        state="excluded"
                                        size="supporting"
                                      />
                                    ) : (
                                      <LifecycleText key="state" kind="record" state="ended" size="supporting" />
                                    ),
                                    <DateText key="date" value={exclusion.excludedAt} />,
                                    exclusion.endedAt ? (
                                      <>
                                        Ended <DateText value={exclusion.endedAt} />
                                      </>
                                    ) : false,
                                  ]}
                                />
                              }
                              body={exclusion.reason}
                            />
                          }
                        />
                      ))}
                    </Rows>
                  )}
                  {(exclusionsPage > 1 || exclusionsNextBefore !== null) && (
                    <Pager
                      label="Directory exclusion pages"
                      page={exclusionsPage}
                      pageSize={REGISTER_PAGE_SIZE}
                      itemCount={exclusions.length}
                      hasMore={exclusionsNextBefore !== null}
                      isDisabled={exclusionsLoading}
                      onChange={goToExclusionsPage}
                    />
                  )}
                </>
              )}
            </ContentStack>
          )}
        </PeekBlock>
      </InfoDrawer>

      <OverlayPresence value={dialog?.kind === "new_group"}>
        <FormDrawer
          title="New audience group"
          size="wide"
          isOpen
          onClose={closeDialog}
          onSubmit={() => void submitDialog()}
          submitLabel="Create group"
          isSubmitting={dialogSubmitting}
          isDirty={Boolean(groupName.trim() || groupDescription.trim() || pickedPersonIds.length > 0)}
          disabledReason={!groupName.trim() ? "Enter a group name." : undefined}
          error={dialogError || undefined}
        >
          <TextInput
            label="Group name"
            placeholder="For example Engineering"
            value={groupName}
            isDisabled={dialogSubmitting}
            onChange={setGroupName}
          />
          <TextInput
            label="Description"
            isOptional
            placeholder="Who belongs in this group"
            value={groupDescription}
            isDisabled={dialogSubmitting}
            onChange={setGroupDescription}
          />
          <TightStack>
            {showDialogPeopleSearch && (
              <TextInput
                label="Search directory people"
                isOptional
                type="search"
                startIcon="search"
                hasClear
                placeholder="Search directory by name, email, or department"
                value={dialogPeoplePicker.searchQuery}
                isDisabled={dialogSubmitting}
                onChange={dialogPeoplePicker.setSearchQuery}
              />
            )}
            <MultiSelector
              triggerDisplay="labels"
              label="Initial members"
              isOptional
              placeholder={!dialogPeoplePicker.hasLoaded && dialogPeoplePicker.loading ? "Loading people" : "Select people"}
              options={newGroupPeopleOptions}
              value={pickedPersonIds}
              onChange={setPickedPersonIds}
              hasSearch
              searchPlaceholder="Search people"
              hasClear
              emptyText={
                dialogPeoplePicker.searchQuery.trim()
                  ? "No matching active people"
                  : "No active people in the directory yet"
              }
              isLoading={dialogPeoplePicker.loading}
              isDisabled={dialogSubmitting}
            />
            {dialogPeoplePicker.error && (
              <PageFailure
                kind="load"
                title={dialogPeoplePicker.error}
                onRetry={dialogPeoplePicker.retry}
              />
            )}
            {dialogPeoplePicker.hasMore && (
              <Actions>
                <Button
                  type="button"
                  label="Load more people"
                  variant="ghost"
                  isLoading={dialogPeoplePicker.loadingMore}
                  isDisabled={dialogSubmitting}
                  onClick={dialogPeoplePicker.loadMore}
                />
              </Actions>
            )}
          </TightStack>
        </FormDrawer>
      </OverlayPresence>

      <OverlayPresence value={dialog?.kind === "add_members" ? dialog.group : null}>
        {(activeGroup) => (
          <FormDialog
            title={`Add members to ${activeGroup.name}`}
            isOpen
            onClose={closeDialog}
            onSubmit={() => void submitDialog()}
            submitLabel="Add members"
            isSubmitting={dialogSubmitting}
            disabledReason={pickedPersonIds.length === 0 ? "Select at least one person to add." : undefined}
            error={dialogError || undefined}
          >
            <Text color="secondary">
              New members are automatically added to open distribution rounds of in-force policies that target this group,
              with their own due date.
            </Text>
            <TightStack>
              {showDialogPeopleSearch && (
                <TextInput
                  label="Search directory people"
                  isOptional
                  type="search"
                  startIcon="search"
                  hasClear
                  placeholder="Search directory by name, email, or department"
                  value={dialogPeoplePicker.searchQuery}
                  isDisabled={dialogSubmitting}
                  onChange={dialogPeoplePicker.setSearchQuery}
                />
              )}
              <MultiSelector
                triggerDisplay="labels"
                label="People to add"
                placeholder={!dialogPeoplePicker.hasLoaded && dialogPeoplePicker.loading ? "Loading people" : "Select people"}
                options={addMemberCandidates}
                value={pickedPersonIds}
                onChange={setPickedPersonIds}
                hasSearch
                searchPlaceholder="Search people"
                hasClear
                presentation="adaptive"
                emptyText={
                  dialogPeoplePicker.hasMore
                    ? "Loaded people are already in this group. Search or load more people."
                    : "All active people are already in this group"
                }
                isLoading={dialogPeoplePicker.loading}
                isDisabled={dialogSubmitting}
              />
              {dialogPeoplePicker.error && (
                <PageFailure
                  kind="load"
                  title={dialogPeoplePicker.error}
                  onRetry={dialogPeoplePicker.retry}
                />
              )}
              {dialogPeoplePicker.hasMore && (
                <Actions>
                  <Button
                    type="button"
                    label="Load more people"
                    variant="ghost"
                    isLoading={dialogPeoplePicker.loadingMore}
                    isDisabled={dialogSubmitting}
                    onClick={dialogPeoplePicker.loadMore}
                  />
                </Actions>
              )}
            </TightStack>
          </FormDialog>
        )}
      </OverlayPresence>

      <OverlayPresence value={dialog?.kind === "new_person"}>
        <FormDrawer
          title="Add directory person"
          isOpen
          onClose={closeDialog}
          onSubmit={() => void submitDialog()}
          submitLabel="Add person"
          isSubmitting={dialogSubmitting}
          isDirty={Boolean(
            personName.trim() ||
            personEmail.trim() ||
            personDepartment.trim() ||
            personJoinedOn !== initialPersonJoinedOnRef.current,
          )}
          disabledReason={
            !personName.trim()
              ? "Enter the person's display name."
              : personJoinedRejected
                ? "Enter a valid UTC joined date, or leave it empty."
                : undefined
          }
          error={dialogError || undefined}
        >
          <TextInput
            label="Display name"
            placeholder="For example Jordan Patel"
            value={personName}
            isDisabled={dialogSubmitting}
            onChange={setPersonName}
          />
          <TextInput
            label="Work email"
            isOptional
            placeholder="jordan@example.com"
            value={personEmail}
            isDisabled={dialogSubmitting}
            onChange={setPersonEmail}
          />
          <TextInput
            label="Department"
            isOptional
            placeholder="For example Operations"
            value={personDepartment}
            isDisabled={dialogSubmitting}
            onChange={setPersonDepartment}
          />
          <DateField
            label="Joined on (UTC)"
            isOptional
            presentation="popover"
            value={personJoinedOn}
            isDisabled={dialogSubmitting}
            onChange={setPersonJoinedOn}
            onEntryErrorChange={(entry) => setPersonJoinedRejected(entry !== null)}
          />
        </FormDrawer>
      </OverlayPresence>

      <OverlayPresence value={dialog?.kind === "mark_left" ? dialog.person : null}>
        {(activePerson) => (
          <FormDialog
            title={`Mark ${activePerson.displayName} as left`}
            isOpen
            onClose={closeDialog}
            onSubmit={() => void submitDialog()}
            submitLabel="Mark as left"
            submitVariant="destructive"
            isSubmitting={dialogSubmitting}
            disabledReason={
              leftOnRejected
                ? "Enter a valid UTC leave date, or leave it empty."
                : leftOn && leftOn > todayUtcIso()
                  ? "Leave date cannot be in the future (UTC)."
                  : undefined
            }
            error={dialogError || undefined}
          >
            <Text color="secondary">
              Any open unacknowledged entries for this person close as not required and are excluded from overdue counts.
              Previously recorded acknowledgements stay untouched.
            </Text>
            <DateField
              label="Left on (UTC)"
              isOptional
              presentation="popover"
              value={leftOn}
              isDisabled={dialogSubmitting}
              onChange={setLeftOn}
              onEntryErrorChange={(entry) => setLeftOnRejected(entry !== null)}
            />
            <TextInput
              label="Reason"
              isOptional
              placeholder="Person left the workspace"
              value={leaveReason}
              isDisabled={dialogSubmitting}
              onChange={setLeaveReason}
            />
          </FormDialog>
        )}
      </OverlayPresence>

      <OverlayPresence value={dialog?.kind === "new_exclusion"}>
        <FormDrawer
          title="Record exclusion"
          size="wide"
          isOpen
          onClose={closeDialog}
          onSubmit={() => void submitDialog()}
          submitLabel="Record exclusion"
          isSubmitting={dialogSubmitting}
          isDirty={Boolean(excludePersonId !== null || excludeScope !== defaultExcludeScope || excludeReason.trim())}
          disabledReason={
            !excludePersonId
              ? "Select a person to exclude."
              : !excludeReason.trim()
                ? "Enter a reason for the exclusion."
                : undefined
          }
          error={dialogError || undefined}
        >
          <TightStack>
            {showDialogPeopleSearch && (
              <TextInput
                label="Search directory people"
                isOptional
                type="search"
                startIcon="search"
                hasClear
                placeholder="Search directory by name, email, or department"
                value={dialogPeoplePicker.searchQuery}
                isDisabled={dialogSubmitting}
                onChange={dialogPeoplePicker.setSearchQuery}
              />
            )}
            <Selector
              label="Person"
              placeholder={!dialogPeoplePicker.hasLoaded && dialogPeoplePicker.loading ? "Loading people" : "Select a person"}
              options={exclusionPeopleOptions}
              value={excludePersonId ?? undefined}
              onChange={(value) => setExcludePersonId(value)}
              hasSearch
              searchPlaceholder="Search active people"
              isLoading={dialogPeoplePicker.loading}
              isDisabled={dialogSubmitting}
            />
            {dialogPeoplePicker.error && (
              <PageFailure
                kind="load"
                title={dialogPeoplePicker.error}
                onRetry={dialogPeoplePicker.retry}
              />
            )}
            {dialogPeoplePicker.hasMore && (
              <Actions>
                <Button
                  type="button"
                  label="Load more people"
                  variant="ghost"
                  isLoading={dialogPeoplePicker.loadingMore}
                  isDisabled={dialogSubmitting}
                  onClick={dialogPeoplePicker.loadMore}
                />
              </Actions>
            )}
          </TightStack>
          {policyTitle && (
            <RadioList
              label="Scope"
              value={excludeScope}
              isDisabled={dialogSubmitting}
              onChange={(value) => setExcludeScope(value as "policy" | "workspace")}
            >
              <RadioListItem value="policy" label={`Only ${policyTitle}`} align="first-line" />
              <RadioListItem value="workspace" label="All policies and trainings in this workspace" align="first-line" />
            </RadioList>
          )}
          <TextArea
            label="Reason"
            placeholder="For example Contractor with no access to production systems"
            value={excludeReason}
            isDisabled={dialogSubmitting}
            onChange={setExcludeReason}
          />
        </FormDrawer>
      </OverlayPresence>
    </>
  );
}
