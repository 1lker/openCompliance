import { Trans, useTranslation } from "react-i18next";
import { formatInlineCount } from "../i18n/policiesRisksChecks";
import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { CheckboxInput } from "@astryxdesign/core/CheckboxInput";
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
import UndoDepartureDialog from "../people-register/UndoDepartureDialog";
import { undoDepartureItem } from "../people-register/undoDepartureItem";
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
import { Person } from "../ui/Person";
import { Pager } from "../ui/states";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { LifecycleText } from "../ui/status/LifecycleText";
import { canChangeMembers } from "../workspace-session/capabilities";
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
import { useMissingInput } from "../ui/forms/useMissingInput";

type DirectoryTab = "groups" | "people" | "exclusions";

type ActiveDialog =
  | { kind: "new_group" }
  | { kind: "add_members"; group: PolicyAudienceGroup }
  | { kind: "new_person" }
  | { kind: "mark_left"; person: PolicyDirectoryPerson }
  | { kind: "undo_departure"; person: PolicyDirectoryPerson }
  | { kind: "new_exclusion" };

function todayUtcIso(): ISODateString {
  return new Date().toISOString().slice(0, 10) as ISODateString;
}

/** The account a person signs in with, by name and email. */
function accountName(person: PolicyDirectoryPerson) {
  const name = person.appAccount?.displayName ?? person.displayName;
  return person.appAccountEmail ? `${name} (${person.appAccountEmail})` : name;
}

export default function AudienceDirectoryDrawer({
  access,
  policyId,
  policyTitle,
  isOpen,
  onClose,
  onChanged,
  onScopeError,
  addPersonOnly = false,
}: {
  access: WorkspaceAccess;
  /**
   * Open straight on the Add person form, without the directory behind it: the People page's own "Add person". The
   * whole drawer closes with that form.
   */
  addPersonOnly?: boolean;
  /** The policy the directory is opened from; left out on the People page, where exclusions are workspace-wide. */
  policyId?: string;
  policyTitle?: string;
  isOpen: boolean;
  onClose: () => void;
  onChanged: () => void;
  onScopeError: (failure: unknown) => void;
}) {
  const { t } = useTranslation("policies-risks-checks");
  const toast = useActionToast();
  const [tab, setTab] = useState<DirectoryTab>("groups");
  const { tabId, panelId } = useTabPanelIds<DirectoryTab>();

  const [groups, setGroups] = useState<PolicyAudienceGroup[]>([]);
  const [groupsNextBefore, setGroupsNextBefore] = useState<string | null>(null);
  const [groupsPage, setGroupsPage] = useState(1);
  const [groupsCursors, setGroupsCursors] = useState<Array<string | null>>([null]);
  const [groupsLoading, setGroupsLoading] = useState(false);
  const [groupsHasLoaded, setGroupsHasLoaded] = useState(false);
  const [groupsErrorKey, setGroupsErrorKey] = useState("");
  const groupsError = groupsErrorKey && t(groupsErrorKey);

  const [people, setPeople] = useState<PolicyDirectoryPerson[]>([]);
  const [peopleNextBefore, setPeopleNextBefore] = useState<string | null>(null);
  const [peoplePage, setPeoplePage] = useState(1);
  const [peopleCursors, setPeopleCursors] = useState<Array<string | null>>([null]);
  const [peopleLoading, setPeopleLoading] = useState(false);
  const [peopleHasLoaded, setPeopleHasLoaded] = useState(false);
  const [peopleErrorKey, setPeopleErrorKey] = useState("");
  const peopleError = peopleErrorKey && t(peopleErrorKey);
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
  const [exclusionsErrorKey, setExclusionsErrorKey] = useState("");
  const exclusionsError = exclusionsErrorKey && t(exclusionsErrorKey);

  const [actionBusy, setActionBusy] = useState(false);
  const [syncHrConflicts, setSyncHrConflicts] = useState<PolicyDirectoryHrConflict[]>([]);

  const [dialog, setDialog] = useState<ActiveDialog | null>(null);
  const [dialogErrorKey, setDialogErrorKey] = useState("");
  const dialogError = dialogErrorKey && t(dialogErrorKey);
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
  const [closesMembership, setClosesMembership] = useState(true);
  const canManageMembers = canChangeMembers(access);
  /** Whether marking the person as left can close their app membership here and now. */
  const canCloseMembership = (person: PolicyDirectoryPerson) =>
    canManageMembers && person.appMembership === "open" && person.appAccount?.id !== access.memberId;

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
      setGroupsErrorKey("");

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
          setGroupsErrorKey("ack.loadGroupsFailed");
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
      setPeopleErrorKey("");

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
          setPeopleErrorKey("ack.loadPeopleFailed");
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
      setExclusionsErrorKey("");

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
          setExclusionsErrorKey("ack.loadExclusionsFailed");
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
      setDialogErrorKey("");
      setPeopleQuery("");
      setGroupsHasLoaded(false);
      setGroupsPage(1);
      setGroupsCursors([null]);
      setGroupsNextBefore(null);
      setGroupsErrorKey("");
      setPeopleHasLoaded(false);
      setPeoplePage(1);
      setPeopleCursors([null]);
      setPeopleNextBefore(null);
      setPeopleErrorKey("");
      setExclusionsHasLoaded(false);
      setExclusionsPage(1);
      setExclusionsCursors([null]);
      setExclusionsNextBefore(null);
      setExclusionsErrorKey("");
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
        label: person.email ? t("ack.nameAndEmail", { name: person.displayName, email: person.email }) : person.displayName,
      });
    }
    for (const personId of pickedPersonIds) {
      if (seen.has(personId)) continue;
      seen.add(personId);
      const known = dialogPeoplePicker.knownById.get(personId);
      options.push({
        value: personId,
        label: known
          ? (known.email ? t("ack.nameAndEmail", { name: known.displayName, email: known.email }) : known.displayName)
          : t("ack.personId", { id: personId }),
      });
    }
    return options;
  }, [dialogPeoplePicker.knownById, dialogPeoplePicker.people, pickedPersonIds, t]);

  const exclusionPeopleOptions = useMemo(() => {
    const options: Array<{ value: string; label: string }> = [];
    const seen = new Set<string>();
    for (const person of dialogPeoplePicker.people) {
      seen.add(person.id);
      options.push({
        value: person.id,
        label: person.email ? t("ack.nameAndEmail", { name: person.displayName, email: person.email }) : person.displayName,
      });
    }
    if (excludePersonId && !seen.has(excludePersonId)) {
      const known = dialogPeoplePicker.knownById.get(excludePersonId);
      options.push({
        value: excludePersonId,
        label: known
          ? (known.email ? t("ack.nameAndEmail", { name: known.displayName, email: known.email }) : known.displayName)
          : t("ack.personId", { id: excludePersonId }),
      });
    }
    return options;
  }, [dialogPeoplePicker.knownById, dialogPeoplePicker.people, excludePersonId, t]);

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
        label: person.email ? t("ack.nameAndEmail", { name: person.displayName, email: person.email }) : person.displayName,
      });
    }
    for (const personId of pickedPersonIds) {
      if (seen.has(personId) || existing.has(personId)) continue;
      seen.add(personId);
      const known = dialogPeoplePicker.knownById.get(personId);
      options.push({
        value: personId,
        label: known
          ? (known.email ? t("ack.nameAndEmail", { name: known.displayName, email: known.email }) : known.displayName)
          : t("ack.personId", { id: personId }),
      });
    }
    return options;
  }, [dialog, dialogPeoplePicker.knownById, dialogPeoplePicker.people, pickedPersonIds, t]);

  const showDialogPeopleSearch =
    dialogPeoplePicker.hasMultiplePages || dialogPeoplePicker.hasMore || dialogPeoplePicker.searchQuery.length > 0;

  function closeDialog() {
    if (dialogSubmitting) return;
    dialogRequestRef.current = undefined;
    setDialog(null);
    setDialogErrorKey("");
  }

  // "Add person" from the People page: the form opens on its own and closing it closes the directory too.
  const addPersonShownRef = useRef(false);
  useEffect(() => {
    if (!addPersonOnly) return;
    if (!isOpen) {
      addPersonShownRef.current = false;
      return;
    }
    if (dialog === null && !addPersonShownRef.current) {
      addPersonShownRef.current = true;
      openNewPerson();
    } else if (dialog === null && addPersonShownRef.current) {
      onClose();
    }
  }, [addPersonOnly, isOpen, dialog, onClose, openNewPerson]);

  function openNewGroup() {
    subOpenerRef.current = newGroupBtnRef.current;
    dialogRequestRef.current = undefined;
    setGroupName("");
    setGroupDescription("");
    setPickedPersonIds([]);
    setDialogErrorKey("");
    setDialog({ kind: "new_group" });
  }

  function openAddMembers(group: PolicyAudienceGroup) {
    subOpenerRef.current = groupAddBtnsRef.current.get(group.id) ?? newGroupBtnRef.current;
    dialogRequestRef.current = undefined;
    setPickedPersonIds([]);
    setDialogErrorKey("");
    setDialog({ kind: "add_members", group });
  }

  function openNewPerson() {
    // No join date by default: someone added for an existing team did not join today, and a wrong date is worse
    // than none.
    const initialJoined = undefined;
    subOpenerRef.current = addPersonBtnRef.current;
    dialogRequestRef.current = undefined;
    initialPersonJoinedOnRef.current = initialJoined;
    setPersonName("");
    setPersonEmail("");
    setPersonDepartment("");
    setPersonJoinedOn(initialJoined);
    setPersonJoinedRejected(false);
    setDialogErrorKey("");
    setDialog({ kind: "new_person" });
  }

  function openMarkLeft(person: PolicyDirectoryPerson) {
    subOpenerRef.current = personMenuBtnsRef.current.get(person.id) ?? addPersonBtnRef.current;
    dialogRequestRef.current = undefined;
    setLeftOn(todayUtcIso());
    setLeftOnRejected(false);
    setLeaveReason("");
    setClosesMembership(true);
    setDialogErrorKey("");
    setDialog({ kind: "mark_left", person });
  }

  function openUndoDeparture(person: PolicyDirectoryPerson) {
    subOpenerRef.current = personMenuBtnsRef.current.get(person.id) ?? addPersonBtnRef.current;
    setDialog({ kind: "undo_departure", person });
  }

  function openNewExclusion() {
    subOpenerRef.current = recordExclusionBtnRef.current;
    dialogRequestRef.current = undefined;
    setExcludePersonId(null);
    setExcludeScope(defaultExcludeScope);
    setExcludeReason("");
    setDialogErrorKey("");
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
          ? t("ack.skippedHr", { count: result.hrConflictCount, value: formatInlineCount(result.hrConflictCount) })
          : "";
      toast.done(
        t("ack.syncSummary", {
          added: formatInlineCount(result.addedCount),
          updated: formatInlineCount(result.updatedCount),
          joiners: formatInlineCount(result.joinersPropagatedCount),
          leavers: formatInlineCount(result.leaversClosedCount),
          conflicts: conflictSuffix,
        }),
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
        toast.failed(t("ack.syncConflict"));
      } else {
        toast.failed(t("ack.syncFailed"));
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
      toast.done(t("ack.removedFromGroup", { name: displayName, group: group.name }));
      reloadAll();
      onChanged();
    } catch (failure: unknown) {
      if (controller.signal.aborted) return;
      if (isScopeFailure(failure)) {
        onScopeErrorRef.current(failure);
        onCloseRef.current();
        return;
      }
      toast.failed(t("ack.removeFromGroupFailed", { name: displayName, group: group.name }));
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
          ? t("ack.exclusionEndedReopened", {
              name: exclusion.personDisplayName,
              count: result.affectedRecipientsCount,
              value: formatInlineCount(result.affectedRecipientsCount),
            })
          : t("ack.exclusionEnded", { name: exclusion.personDisplayName }),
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
        toast.failed(t("ack.endExclusionConflict", { name: exclusion.personDisplayName }));
      } else {
        toast.failed(t("ack.endExclusionFailed", { name: exclusion.personDisplayName }));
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
    setDialogErrorKey("");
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
        toast.done(t("ack.groupCreated", { name: trimmedName }));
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
            ? t("ack.membersPropagated", {
                count: res.addedCount,
                value: formatInlineCount(res.addedCount),
                group: dialog.group.name,
                rounds: t("ack.openRounds", {
                  count: res.propagatedRoundsCount,
                  value: formatInlineCount(res.propagatedRoundsCount),
                }),
              })
            : t("ack.membersAdded", { count: res.addedCount, value: formatInlineCount(res.addedCount), group: dialog.group.name }),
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
        toast.done(t("ack.addedToDirectory", { name: trimmedName }));
      } else if (dialog.kind === "mark_left") {
        const input = {
          leftOn: leftOn ?? null,
          reason: leaveReason.trim() || null,
          ...(canCloseMembership(dialog.person) && {
            closeMembership: closesMembership, accountMemberId: dialog.person.appAccount?.id,
          }),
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
          res.membershipClosed ? [
            t("ack.leftMembershipClosed", { name: dialog.person.displayName }),
            res.closedRecipientsCount > 0
              && t("ack.entriesClosed", { count: res.closedRecipientsCount, value: formatInlineCount(res.closedRecipientsCount) }),
          ].filter(Boolean).join(" ") : res.closedRecipientsCount > 0
            ? t("ack.leftAndClosed", {
                count: res.closedRecipientsCount,
                value: formatInlineCount(res.closedRecipientsCount),
                name: dialog.person.displayName,
              })
            : t("ack.personLeft", { name: dialog.person.displayName }),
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
            ? t("ack.exclusionUpdated", {
                count: res.affectedRecipientsCount,
                value: formatInlineCount(res.affectedRecipientsCount),
              })
            : t("ack.exclusionRecorded"),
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
        setDialogErrorKey("ack.duplicateGroup");
      } else if (code === "person_email_taken") {
        setDialogErrorKey("ack.personEmailTaken");
      } else if (code === "last_operator") {
        setDialogErrorKey("ack.membershipStays");
        reloadAll();
      } else if (code === "person_account_changed") {
        setDialogErrorKey("ack.accountChanged");
        reloadAll();
      } else if (code === "example_roster_member") {
        setDialogErrorKey("ack.exampleAccountStays");
      } else if (code === "policy_exclusion_already_active") {
        setDialogErrorKey("ack.duplicateExclusion");
      } else if (code === "request_id_reused") {
        dialogRequestRef.current = undefined;
        setDialogErrorKey("ack.submissionConflict");
      } else {
        setDialogErrorKey("ack.saveDirectoryFailed");
      }
    } finally {
      if (mutationAbortRef.current === controller) mutationAbortRef.current = null;
    }
  }

  const groupsTabLabel =
    groupsHasLoaded && groupsPage === 1 && groupsNextBefore === null
      ? t("ack.groupsTab", { value: formatInlineCount(groups.length) })
      : t("ack.groups");
  const peopleTabLabel =
    peopleHasLoaded && peoplePage === 1 && peopleNextBefore === null && trimmedPeopleQuery === ""
      ? t("ack.peopleTab", { value: formatInlineCount(people.length) })
      : t("ack.people");
  const exclusionsTabLabel =
    exclusionsHasLoaded && exclusionsPage === 1 && exclusionsNextBefore === null
      ? t("ack.exclusionsTab", { value: formatInlineCount(exclusions.filter((e) => e.active).length) })
      : t("ack.exclusions");

  const peopleCountText =
    peopleError || (!peopleHasLoaded && peopleLoading)
      ? undefined
      : t("ack.peopleCount", { count: people.length, value: formatInlineCount(people.length) });

  const { showMissing, missingStatus } = useMissingInput(dialog?.kind === "new_group" ? (groupName.trim() ? null : ["groupName", t("ack.groupNameRequired")])
    : dialog?.kind === "add_members" ? (pickedPersonIds.length > 0 ? null : ["people", t("ack.selectPeopleToAdd")])
      : dialog?.kind === "new_person"
        ? (!personName.trim() ? ["personName", t("ack.displayNameRequired")] : personJoinedRejected ? ["joinedOn", t("ack.invalidJoined")] : null)
        : dialog?.kind === "mark_left"
          ? (leftOnRejected ? ["leftOn", t("ack.invalidLeave")] : leftOn && leftOn > todayUtcIso() ? ["leftOn", t("ack.futureLeave")] : null)
          : dialog?.kind === "new_exclusion"
            ? (!excludePersonId ? ["excludePerson", t("ack.selectExcludedPerson")] : !excludeReason.trim() ? ["excludeReason", t("ack.enterExclusionReason")] : null)
            : null, dialog);
  return (
    <>
      <InfoDrawer
        title={policyTitle ? t("ack.directoryAndExclusions") : t("ack.directoryTitle")}
        subtitle={policyTitle || undefined}
        isOpen={isOpen && dialog === null && !addPersonOnly}
        onClose={onClose}
        isBusy={actionBusy}
        wholeTimes
      >
        <PeekBlock>
          <Text color="secondary">
            {t("ack.directoryHint")}
          </Text>

          <TabList
            role="tablist"
            value={tab}
            onChange={(value) => setTab(value as DirectoryTab)}
            aria-label={t("ack.directorySections")}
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
                <RegionSkeleton label={t("ack.loadingAudienceGroups")} rows={3} />
              )}

              {!(groupsLoading && !groupsHasLoaded) && !groupsError && (
                <>
                  <Actions stretchBelow="narrow">
                    <Button
                      ref={newGroupBtnRef}
                      label={t("ack.newGroup")}
                      variant="secondary"
                      isDisabled={actionBusy}
                      onClick={openNewGroup}
                    />
                  </Actions>
                  {groups.length === 0 ? (
                    <EmptyState
                      isCompact
                      headingLevel={3}
                      title={t("ack.noAudienceGroups")}
                      description={t("ack.createGroupHint")}
                    />
                  ) : (
                    <Rows aria-label={t("ack.audienceGroups")}>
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
                                  {t(group.description ? "ack.activeMembersDescription" : "ack.activeMembersCount", {
                                    count: group.memberCount,
                                    value: formatInlineCount(group.memberCount),
                                    description: group.description,
                                  })}
                                </Text>
                              </TightStack>
                            }
                            endContent={
                              <Button
                                ref={(element) => {
                                  if (element) groupAddBtnsRef.current.set(group.id, element);
                                  else groupAddBtnsRef.current.delete(group.id);
                                }}
                                label={t("ack.addMembers")}
                                variant="ghost"
                                isDisabled={actionBusy}
                                onClick={() => openAddMembers(group)}
                              />
                            }
                            description={
                              <TightStack>
                                {activeMembers.length > 0 ? (
                                  <TokenList aria-label={t("ack.activeMembers", { group: group.name })}>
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
                                  <Text color="secondary">{t("ack.noActiveMembers")}</Text>
                                )}
                                {inactiveMembers.length > 0 && (
                                  <TokenList aria-label={t("ack.formerMembers", { group: group.name })}>
                                    {inactiveMembers.map((member) => (
                                      <Token
                                        key={member.personId}
                                        label={t("ack.inactiveMember", { name: member.displayName })}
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
                      label={t("ack.groupPages")}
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
                  label={t("ack.addPerson")}
                  variant="secondary"
                  isDisabled={actionBusy}
                  onClick={openNewPerson}
                />
                <Button
                  label={t("ack.syncMembers")}
                  variant="secondary"
                  isLoading={actionBusy}
                  onClick={() => void handleSync()}
                />
              </Actions>
              <FilterBar label={t("ack.filterPeople")} count={peopleCountText}>
                <TextInput
                  label={t("ack.searchPeople")}
                  isLabelHidden
                  type="search"
                  startIcon="search"
                  placeholder={t("ack.searchHint")}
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
                  title={t("ack.conflictsSkipped", { count: syncHrConflicts.length, value: formatInlineCount(syncHrConflicts.length) })}
                  description={(
                    <TightStack>
                      {syncHrConflicts.slice(0, 5).map((conflict) => (
                        <Text key={`${conflict.workEmail}:${conflict.kind}`} type="supporting">
                          {t("ack.conflictDetail", { email: conflict.workEmail, detail: conflict.detail })}
                        </Text>
                      ))}
                      {syncHrConflicts.length > 5 && (
                        <Text type="supporting">
                          {t("ack.moreConflicts", {
                            count: syncHrConflicts.length - 5,
                            value: formatInlineCount(syncHrConflicts.length - 5),
                          })}
                        </Text>
                      )}
                      <Text type="supporting">
                        {t("ack.resolveConflicts")}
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
                <RegionSkeleton label={t("ack.loadingDirectoryPeople")} rows={3} />
              )}
              {!(peopleLoading && !peopleHasLoaded) && !peopleError && (
                <>
                  {people.length === 0 ? (
                    <EmptyState
                      isCompact
                      headingLevel={3}
                      title={t("ack.noMatchingPeople")}
                      description={t("ack.buildAudience")}
                    />
                  ) : (
                    <Rows aria-label={t("ack.directoryPeople")}>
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
                                label={t("ack.actionsFor", { name: person.displayName })}
                                alignment="end"
                                isDisabled={actionBusy}
                                items={[
                                  {
                                    label: t("ack.markLeft"),
                                    variant: "destructive",
                                    onClick: () => openMarkLeft(person),
                                  },
                                ]}
                              />
                            ) : (
                              <MoreMenu
                                ref={(element) => {
                                  if (element) personMenuBtnsRef.current.set(person.id, element);
                                  else personMenuBtnsRef.current.delete(person.id);
                                }}
                                label={t("ack.actionsFor", { name: person.displayName })}
                                alignment="end"
                                isDisabled={actionBusy}
                                items={[undoDepartureItem(access, person.appMembership, () => openUndoDeparture(person))]}
                              />
                            )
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
                                  person.memberRole
                                    ? t("ack.personRole", { role: t(`ack.role.${person.memberRole}`) })
                                    : t("ack.directoryOnly"),
                                  person.leftOn ? (
                                    <Trans
                                      ns="policies-risks-checks"
                                      i18nKey="ack.leftDate"
                                      components={{ date: <DateText value={person.leftOn} /> }}
                                    />
                                  ) : person.groups.length > 0 ? (
                                    t("ack.personGroups", { groups: person.groups.map((g) => g.name).join(", ") })
                                  ) : (
                                    t("ack.noGroups")
                                  ),
                                ]}
                              />
                              {person.activeWorkspaceExclusion && (
                                <Text type="supporting" color="secondary">
                                  {t("ack.workspaceExclusion", { reason: person.activeWorkspaceExclusion.reason })}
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
                      label={t("ack.peoplePages")}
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
                <RegionSkeleton label={t("ack.loadingExclusions")} rows={3} />
              )}

              {!(exclusionsLoading && !exclusionsHasLoaded) && !exclusionsError && (
                <>
                  <Actions stretchBelow="narrow">
                    <Button
                      ref={recordExclusionBtnRef}
                      label={t("ack.recordExclusion")}
                      variant="secondary"
                      isDisabled={actionBusy}
                      onClick={openNewExclusion}
                    />
                  </Actions>
                  {exclusions.length === 0 ? (
                    <EmptyState
                      isCompact
                      headingLevel={3}
                      title={t("ack.noExclusions")}
                      description={t("ack.exclusionsHint")}
                    />
                  ) : (
                    <Rows aria-label={t("ack.directoryExclusions")}>
                      {exclusions.map((exclusion) => (
                        <ListItem
                          key={exclusion.id}
                          align="start"
                          label={
                            <Person
                              person={{ id: exclusion.memberId ?? exclusion.personId, displayName: exclusion.personDisplayName }}
                              secondary={exclusion.policyTitle ? t("ack.policyTitle", { title: exclusion.policyTitle }) : t("ack.allPoliciesAndTrainings")}
                            />
                          }
                          endContent={
                            exclusion.active ? (
                              <Button
                                label={t("ack.endExclusion")}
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
                                      <Trans
                                        ns="policies-risks-checks"
                                        i18nKey="ack.endedDate"
                                        components={{ date: <DateText value={exclusion.endedAt} /> }}
                                      />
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
                      label={t("ack.exclusionPages")}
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
          title={t("ack.newAudienceGroup")}
          size="wide"
          isOpen
          onClose={closeDialog}
          onSubmit={() => void submitDialog()}
          submitLabel={t("ack.createGroup")}
          isSubmitting={dialogSubmitting}
          isDirty={Boolean(groupName.trim() || groupDescription.trim() || pickedPersonIds.length > 0)}
          onMissing={showMissing}
          error={dialogError || undefined}
        >
          <TextInput
            label={t("ack.groupName")} status={missingStatus("groupName")}
            placeholder={t("ack.groupPlaceholder")}
            value={groupName}
            isDisabled={dialogSubmitting}
            onChange={setGroupName}
          />
          <TextInput
            label={t("ack.description")}
            isOptional
            placeholder={t("ack.descriptionPlaceholder")}
            value={groupDescription}
            isDisabled={dialogSubmitting}
            onChange={setGroupDescription}
          />
          <TightStack>
            {showDialogPeopleSearch && (
              <TextInput
                label={t("ack.searchDirectoryPeople")}
                isOptional
                type="search"
                startIcon="search"
                hasClear
                placeholder={t("ack.searchDirectoryHint")}
                value={dialogPeoplePicker.searchQuery}
                isDisabled={dialogSubmitting}
                onChange={dialogPeoplePicker.setSearchQuery}
              />
            )}
            <MultiSelector
              triggerDisplay="labels"
              label={t("ack.initialMembers")}
              isOptional
              placeholder={!dialogPeoplePicker.hasLoaded && dialogPeoplePicker.loading ? t("ack.loadingPeople") : t("ack.selectPeople")}
              options={newGroupPeopleOptions}
              value={pickedPersonIds}
              onChange={setPickedPersonIds}
              hasSearch
              searchPlaceholder={t("ack.searchPeople")}
              hasClear
              emptyText={
                dialogPeoplePicker.searchQuery.trim()
                  ? t("ack.noMatchingActive")
                  : t("ack.noActivePeople")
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
                  label={t("ack.loadMorePeople")}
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
            title={t("ack.addMembersTo", { group: activeGroup.name })}
            isOpen
            onClose={closeDialog}
            onSubmit={() => void submitDialog()}
            submitLabel={t("ack.addMembers")}
            isSubmitting={dialogSubmitting}
            onMissing={showMissing}
            error={dialogError || undefined}
          >
            <Text color="secondary">
              {t("ack.addMembersHint")}
            </Text>
            <TightStack>
              {showDialogPeopleSearch && (
                <TextInput
                  label={t("ack.searchDirectoryPeople")}
                  isOptional
                  type="search"
                  startIcon="search"
                  hasClear
                  placeholder={t("ack.searchDirectoryHint")}
                  value={dialogPeoplePicker.searchQuery}
                  isDisabled={dialogSubmitting}
                  onChange={dialogPeoplePicker.setSearchQuery}
                />
              )}
              <MultiSelector
                triggerDisplay="labels"
                label={t("ack.peopleToAdd")} status={missingStatus("people")}
                placeholder={!dialogPeoplePicker.hasLoaded && dialogPeoplePicker.loading ? t("ack.loadingPeople") : t("ack.selectPeople")}
                options={addMemberCandidates}
                value={pickedPersonIds}
                onChange={setPickedPersonIds}
                hasSearch
                searchPlaceholder={t("ack.searchPeople")}
                hasClear
                presentation="adaptive"
                emptyText={
                  dialogPeoplePicker.hasMore
                    ? t("ack.loadedAlreadyInGroup")
                    : t("ack.allInGroup")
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
                    label={t("ack.loadMorePeople")}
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
          title={t("ack.addPerson")}
          isOpen
          onClose={closeDialog}
          onSubmit={() => void submitDialog()}
          submitLabel={t("ack.addPerson")}
          isSubmitting={dialogSubmitting}
          isDirty={Boolean(
            personName.trim() ||
            personEmail.trim() ||
            personDepartment.trim() ||
            personJoinedOn !== initialPersonJoinedOnRef.current,
          )}
          onMissing={showMissing}
          error={dialogError || undefined}
        >
          <TextInput
            label={t("ack.displayName")} status={missingStatus("personName")}
            placeholder={t("ack.namePlaceholder")}
            value={personName}
            isDisabled={dialogSubmitting}
            onChange={setPersonName}
          />
          <TextInput
            label={t("ack.workEmail")}
            isOptional
            placeholder={t("ack.emailPlaceholder")}
            value={personEmail}
            isDisabled={dialogSubmitting}
            onChange={setPersonEmail}
          />
          <TextInput
            label={t("ack.department")}
            isOptional
            placeholder={t("ack.departmentPlaceholder")}
            value={personDepartment}
            isDisabled={dialogSubmitting}
            onChange={setPersonDepartment}
          />
          <DateField
            label={t("ack.joinedOn")} status={missingStatus("joinedOn")}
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
            title={t("ack.markPersonLeft", { name: activePerson.displayName })}
            isOpen
            onClose={closeDialog}
            onSubmit={() => void submitDialog()}
            submitLabel={t("ack.markAsLeft")}
            submitVariant="destructive"
            isSubmitting={dialogSubmitting}
            onMissing={showMissing}
            error={dialogError || undefined}
          >
            <Text color="secondary">
              {t("ack.markLeftHint")}
            </Text>
            <DateField
              label={t("ack.leftOn")} status={missingStatus("leftOn")}
              isOptional
              presentation="popover"
              value={leftOn}
              isDisabled={dialogSubmitting}
              onChange={setLeftOn}
              onEntryErrorChange={(entry) => setLeftOnRejected(entry !== null)}
            />
            <TextInput
              label={t("ack.reason")}
              isOptional
              placeholder={t("ack.leftWorkspace")}
              value={leaveReason}
              isDisabled={dialogSubmitting}
              onChange={setLeaveReason}
            />
            {canCloseMembership(activePerson) ? (
              <CheckboxInput
                label={t("ack.closeMembership")}
                description={closesMembership
                  ? t("ack.closeMembershipHint", { account: accountName(activePerson) })
                  : t("ack.keepMembershipHint")}
                value={closesMembership}
                isDisabled={dialogSubmitting}
                onChange={setClosesMembership}
              />
            ) : activePerson.appMembership && (
              <Text color="secondary">
                {t(activePerson.appMembership === "last_administrator" ? "ack.membershipLastAdministrator"
                  : activePerson.appMembership === "recovery_account" ? "ack.membershipRecoveryAccount"
                    : activePerson.appMembership === "several_accounts" ? "ack.membershipSeveralAccounts"
                    : activePerson.appAccount?.id === access.memberId ? "ack.membershipOwn" : "ack.membershipForAdministrator")}
              </Text>
            )}
          </FormDialog>
        )}
      </OverlayPresence>

      <OverlayPresence value={dialog?.kind === "undo_departure" ? dialog.person : null}>
        {(person) => (
          <UndoDepartureDialog
            access={access}
            person={person}
            membership={person.appMembership}
            closedRole={person.closedRole}
            onClose={closeDialog}
            onUndone={() => { reloadAll(); onChanged(); }}
            onScopeError={onScopeError}
          />
        )}
      </OverlayPresence>

      <OverlayPresence value={dialog?.kind === "new_exclusion"}>
        <FormDrawer
          title={t("ack.recordExclusion")}
          size="wide"
          isOpen
          onClose={closeDialog}
          onSubmit={() => void submitDialog()}
          submitLabel={t("ack.recordExclusion")}
          isSubmitting={dialogSubmitting}
          isDirty={Boolean(excludePersonId !== null || excludeScope !== defaultExcludeScope || excludeReason.trim())}
          onMissing={showMissing}
          error={dialogError || undefined}
        >
          <TightStack>
            {showDialogPeopleSearch && (
              <TextInput
                label={t("ack.searchDirectoryPeople")}
                isOptional
                type="search"
                startIcon="search"
                hasClear
                placeholder={t("ack.searchDirectoryHint")}
                value={dialogPeoplePicker.searchQuery}
                isDisabled={dialogSubmitting}
                onChange={dialogPeoplePicker.setSearchQuery}
              />
            )}
            <Selector
              label={t("ack.person")} status={missingStatus("excludePerson")}
              placeholder={!dialogPeoplePicker.hasLoaded && dialogPeoplePicker.loading ? t("ack.loadingPeople") : t("ack.selectPerson")}
              options={exclusionPeopleOptions}
              value={excludePersonId ?? undefined}
              onChange={(value) => setExcludePersonId(value)}
              hasSearch
              searchPlaceholder={t("ack.searchActivePeople")}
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
                  label={t("ack.loadMorePeople")}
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
              label={t("ack.scope")}
              value={excludeScope}
              isDisabled={dialogSubmitting}
              onChange={(value) => setExcludeScope(value as "policy" | "workspace")}
            >
              <RadioListItem value="policy" label={t("ack.onlyPolicy", { policy: policyTitle })} align="first-line" />
              <RadioListItem value="workspace" label={t("ack.workspaceScope")} align="first-line" />
            </RadioList>
          )}
          <TextArea
            label={t("ack.reason")} status={missingStatus("excludeReason")}
            placeholder={t("ack.exclusionPlaceholder")}
            value={excludeReason}
            isDisabled={dialogSubmitting}
            onChange={setExcludeReason}
          />
        </FormDrawer>
      </OverlayPresence>
    </>
  );
}
