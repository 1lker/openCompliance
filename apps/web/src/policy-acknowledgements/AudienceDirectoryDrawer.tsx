import type { ISODateString } from "@astryxdesign/core/Calendar";
import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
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
  InlineRow,
  ItemLines,
  Rows,
  TightStack,
  TokenList,
} from "../ui/layout";
import { FormDialog } from "../ui/overlay/Dialogs";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { InfoDrawer } from "../ui/overlay/InfoDrawer";
import { PeekBlock } from "../ui/overlay/PeekBlock";
import { Person } from "../ui/Person";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { LifecycleText } from "../ui/status/LifecycleText";
import {
  addAudienceGroupMembers,
  createAudienceGroup,
  createAudiencePerson,
  createDirectoryExclusion,
  endDirectoryExclusion,
  listAllAudienceGroups,
  listAllDirectoryExclusions,
  listAudiencePeople,
  markAudiencePersonLeft,
  removeAudienceGroupMember,
  syncAudiencePeople,
  type PolicyAudienceGroup,
  type PolicyDirectoryExclusion,
  type PolicyDirectoryPerson,
} from "./transport";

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
  policyId: string;
  policyTitle: string;
  isOpen: boolean;
  onClose: () => void;
  onChanged: () => void;
  onScopeError: (failure: unknown) => void;
}) {
  const toast = useActionToast();
  const [tab, setTab] = useState<DirectoryTab>("groups");
  const [groups, setGroups] = useState<PolicyAudienceGroup[]>([]);
  const [people, setPeople] = useState<PolicyDirectoryPerson[]>([]);
  const [exclusions, setExclusions] = useState<PolicyDirectoryExclusion[]>([]);
  const [loading, setLoading] = useState(false);
  const [hasLoaded, setHasLoaded] = useState(false);
  const [loadError, setLoadError] = useState("");
  const [peopleQuery, setPeopleQuery] = useState("");
  const [actionBusy, setActionBusy] = useState(false);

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
  const [excludeScope, setExcludeScope] = useState<"policy" | "workspace">("policy");
  const [excludeReason, setExcludeReason] = useState("");

  const activeAbort = useRef<AbortController | null>(null);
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
  const onCloseRef = useRef(onClose);
  onCloseRef.current = onClose;
  const onScopeErrorRef = useRef(onScopeError);
  onScopeErrorRef.current = onScopeError;

  const loadAll = useCallback(() => {
    activeAbort.current?.abort();
    const controller = new AbortController();
    activeAbort.current = controller;
    setLoading(true);
    setLoadError("");

    async function readDirectory() {
      const sig = withRequestTimeout(controller.signal);
      const [loadedGroups, loadedExclusions] = await Promise.all([
        listAllAudienceGroups(access, sig),
        listAllDirectoryExclusions(access, { policyId }, sig),
      ]);
      const allPeople: PolicyDirectoryPerson[] = [];
      let before: string | null = null;
      let pages = 0;
      do {
        const page = await listAudiencePeople(access, { before }, sig);
        allPeople.push(...page.people);
        before = page.nextBefore;
        pages += 1;
      } while (before !== null && pages < 20);
      return { loadedGroups, allPeople, loadedExclusions };
    }

    void readDirectory().then(
      ({ loadedGroups, allPeople, loadedExclusions }) => {
        if (controller.signal.aborted) return;
        setGroups(loadedGroups);
        setPeople(allPeople);
        setExclusions(loadedExclusions);
        setHasLoaded(true);
        setLoading(false);
      },
      (failure: unknown) => {
        if (controller.signal.aborted) return;
        setLoading(false);
        if (isScopeFailure(failure)) {
          onScopeErrorRef.current(failure);
          onCloseRef.current();
          return;
        }
        setLoadError("Could not load the audience directory. Try again.");
      },
    );
  }, [access, policyId]);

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
    activeAbort.current?.abort();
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
      activeAbort.current?.abort();
      mutationAbortRef.current?.abort();
      mutationAbortRef.current = null;
      syncRequestIdRef.current = undefined;
      endExclusionRequestRef.current = undefined;
      dialogRequestRef.current = undefined;
      setActionBusy(false);
      setDialogSubmitting(false);
      setDialog(null);
      setDialogError("");
      setHasLoaded(false);
      return undefined;
    }
    setHasLoaded(false);
    loadAll();
    return () => activeAbort.current?.abort();
  }, [isOpen, loadAll]);

  useEffect(() => {
    const hadDialog = hadDialogRef.current;
    hadDialogRef.current = dialog !== null;
    if (!hadDialog || dialog !== null || !isOpen) return;
    const target = subOpenerRef.current;
    subOpenerRef.current = null;
    const frame = window.requestAnimationFrame(() => {
      if (target && target.isConnected) {
        target.focus();
        return;
      }
      const fallback =
        tab === "groups"
          ? newGroupBtnRef.current
          : tab === "people"
            ? addPersonBtnRef.current
            : recordExclusionBtnRef.current;
      if (fallback && fallback.isConnected) {
        fallback.focus();
      }
    });
    return () => window.cancelAnimationFrame(frame);
  }, [dialog, isOpen, tab]);

  const activePeople = useMemo(() => people.filter((person) => person.active), [people]);
  const filteredPeople = useMemo(() => {
    const needle = peopleQuery.trim().toLowerCase();
    if (!needle) return people;
    return people.filter(
      (person) =>
        person.displayName.toLowerCase().includes(needle) ||
        (person.email && person.email.toLowerCase().includes(needle)) ||
        (person.department && person.department.toLowerCase().includes(needle)),
    );
  }, [people, peopleQuery]);

  const activePeopleOptions = useMemo(
    () =>
      activePeople.map((person) => ({
        value: person.id,
        label: person.email ? `${person.displayName} (${person.email})` : person.displayName,
      })),
    [activePeople],
  );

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
    setExcludeScope("policy");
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
      toast.done(
        `Synced directory: ${result.addedCount} added, ${result.updatedCount} updated, ${result.joinersPropagatedCount} joiners propagated, ${result.leaversClosedCount} leavers closed.`,
      );
      loadAll();
      onChanged();
    } catch (failure: unknown) {
      if (controller.signal.aborted) return;
      if (isScopeFailure(failure)) {
        onScopeErrorRef.current(failure);
        onCloseRef.current();
        return;
      }
      toast.failed("Could not sync workspace members and HR directory.");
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
      loadAll();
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
      loadAll();
      onChanged();
    } catch (failure: unknown) {
      if (controller.signal.aborted) return;
      if (isScopeFailure(failure)) {
        onScopeErrorRef.current(failure);
        onCloseRef.current();
        return;
      }
      toast.failed(`Could not end exclusion for ${exclusion.personDisplayName}.`);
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
          policyId: excludeScope === "policy" ? policyId : null,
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
      loadAll();
      onChanged();
    } catch (failure: unknown) {
      if (controller.signal.aborted) return;
      setDialogSubmitting(false);
      if (isScopeFailure(failure)) {
        onScopeErrorRef.current(failure);
        onCloseRef.current();
        return;
      }
      const code = failure instanceof ControlApiError ? failure.code : undefined;
      if (code === "policy_audience_group_exists") {
        setDialogError("An active audience group with this name already exists.");
      } else if (code === "policy_exclusion_already_active") {
        setDialogError("This person already has an active exclusion for the chosen scope.");
      } else {
        setDialogError("Could not save changes. Check the entered values and try again.");
      }
    } finally {
      if (mutationAbortRef.current === controller) mutationAbortRef.current = null;
    }
  }

  const addMemberCandidates = useMemo(() => {
    if (dialog?.kind !== "add_members") return [];
    const existing = new Set(dialog.group.members.map((member) => member.personId));
    return activePeople
      .filter((person) => !existing.has(person.id))
      .map((person) => ({
        value: person.id,
        label: person.email ? `${person.displayName} (${person.email})` : person.displayName,
      }));
  }, [activePeople, dialog]);

  const showInitialSkeleton = loading && !hasLoaded && !loadError;

  return (
    <>
      <InfoDrawer
        title="Audience directory & exclusions"
        subtitle={`Workspace groups, people, and exclusions for ${policyTitle}`}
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

          <TabList value={tab} onChange={(value) => setTab(value as DirectoryTab)} aria-label="Audience directory sections">
            <Tab value="groups" label={`Groups (${groups.length})`} />
            <Tab value="people" label={`People (${people.length})`} />
            <Tab value="exclusions" label={`Exclusions (${exclusions.filter((e) => e.active).length})`} />
          </TabList>
        </PeekBlock>

        <PeekBlock>
          {loadError && (
            <Banner
              status="error"
              role="alert"
              title={loadError}
              endContent={<Button label="Retry" variant="secondary" onClick={loadAll} />}
            />
          )}

          {showInitialSkeleton && <RegionSkeleton label="Loading audience directory" rows={3} />}

          {!showInitialSkeleton && !loadError && tab === "groups" && (
            <ContentStack>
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
                  {groups.map((group) => (
                    <ListItem
                      key={group.id}
                      label={
                        <InlineRow justify="between">
                          <TightStack>
                            <Text weight="semibold">{group.name}</Text>
                            <Text type="supporting" color="secondary" hasTabularNumbers>
                              {group.memberCount} {group.memberCount === 1 ? "member" : "members"}
                              {group.description ? ` · ${group.description}` : ""}
                            </Text>
                          </TightStack>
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
                        </InlineRow>
                      }
                      description={
                        group.members.length > 0 ? (
                          <TokenList aria-label={`Members of ${group.name}`}>
                            {group.members.map((member) => (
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
                        )
                      }
                    />
                  ))}
                </Rows>
              )}
            </ContentStack>
          )}

          {!showInitialSkeleton && !loadError && tab === "people" && (
            <ContentStack>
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
              <FilterBar
                label="Filter directory people"
                count={`${filteredPeople.length} ${filteredPeople.length === 1 ? "person" : "people"}`}
              >
                <TextInput
                  label="Search people"
                  isLabelHidden
                  type="search"
                  startIcon="search"
                  placeholder="Search by name, email, or department"
                  value={peopleQuery}
                  onChange={setPeopleQuery}
                />
              </FilterBar>
              {filteredPeople.length === 0 ? (
                <EmptyState
                  isCompact
                  headingLevel={3}
                  title="No matching people"
                  description="Sync workspace members and HR or add a directory person to build your policy audience."
                />
              ) : (
                <Rows aria-label="Directory people">
                  {filteredPeople.map((person) => (
                    <ListItem
                      key={person.id}
                      label={
                        <InlineRow justify="between">
                          <Person
                            person={{ id: person.memberId ?? person.id, displayName: person.displayName, active: person.active }}
                            secondary={[person.email, person.department].filter(Boolean).join(" · ") || undefined}
                          />
                          {person.active && (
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
                          )}
                        </InlineRow>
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
            </ContentStack>
          )}

          {!showInitialSkeleton && !loadError && tab === "exclusions" && (
            <ContentStack>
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
                      label={
                        <InlineRow justify="between">
                          <Person
                            person={{ id: exclusion.memberId ?? exclusion.personId, displayName: exclusion.personDisplayName }}
                            secondary={exclusion.policyTitle ? `Policy: ${exclusion.policyTitle}` : "All policies"}
                          />
                          {exclusion.active && (
                            <Button
                              label="End exclusion"
                              variant="ghost"
                              isDisabled={actionBusy}
                              onClick={() => void handleEndExclusion(exclusion)}
                            />
                          )}
                        </InlineRow>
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
            </ContentStack>
          )}
        </PeekBlock>
      </InfoDrawer>

      {dialog?.kind === "new_group" && (
        <FormDrawer
          title="New audience group"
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
          <MultiSelector
            label="Initial members"
            isOptional
            placeholder="Select people"
            options={activePeopleOptions}
            value={pickedPersonIds}
            onChange={setPickedPersonIds}
            hasSearch
            searchPlaceholder="Search people"
            hasClear
            isDisabled={dialogSubmitting}
          />
        </FormDrawer>
      )}

      {dialog?.kind === "add_members" && (
        <FormDialog
          title={`Add members to ${dialog.group.name}`}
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
          <MultiSelector
            label="People to add"
            placeholder="Select people"
            options={addMemberCandidates}
            value={pickedPersonIds}
            onChange={setPickedPersonIds}
            hasSearch
            searchPlaceholder="Search people"
            hasClear
            emptyText="All active people are already in this group"
            isDisabled={dialogSubmitting}
          />
        </FormDialog>
      )}

      {dialog?.kind === "new_person" && (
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
      )}

      {dialog?.kind === "mark_left" && (
        <FormDialog
          title={`Mark ${dialog.person.displayName} as left`}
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

      {dialog?.kind === "new_exclusion" && (
        <FormDrawer
          title="Record exclusion"
          isOpen
          onClose={closeDialog}
          onSubmit={() => void submitDialog()}
          submitLabel="Record exclusion"
          isSubmitting={dialogSubmitting}
          isDirty={Boolean(excludePersonId !== null || excludeScope !== "policy" || excludeReason.trim())}
          disabledReason={
            !excludePersonId
              ? "Select a person to exclude."
              : !excludeReason.trim()
                ? "Enter a reason for the exclusion."
                : undefined
          }
          error={dialogError || undefined}
        >
          <Selector
            label="Person"
            placeholder="Select a person"
            options={activePeopleOptions}
            value={excludePersonId ?? undefined}
            onChange={(value) => setExcludePersonId(value)}
            hasSearch
            searchPlaceholder="Search active people"
            isDisabled={dialogSubmitting}
          />
          <RadioList
            label="Scope"
            value={excludeScope}
            isDisabled={dialogSubmitting}
            onChange={(value) => setExcludeScope(value as "policy" | "workspace")}
          >
            <RadioListItem value="policy" label={`Only ${policyTitle}`} align="first-line" />
            <RadioListItem value="workspace" label="All policies in this workspace" align="first-line" />
          </RadioList>
          <TextArea
            label="Reason"
            placeholder="For example Contractor with no access to production systems"
            value={excludeReason}
            isDisabled={dialogSubmitting}
            onChange={setExcludeReason}
          />
        </FormDrawer>
      )}
    </>
  );
}
