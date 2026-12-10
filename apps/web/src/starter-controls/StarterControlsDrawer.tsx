import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { CheckboxList, CheckboxListItem } from "@astryxdesign/core/CheckboxList";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { FileInput } from "@astryxdesign/core/FileInput";
import { Heading } from "@astryxdesign/core/Heading";
import { RadioList, RadioListItem } from "@astryxdesign/core/RadioList";
import { SegmentedControl, SegmentedControlItem } from "@astryxdesign/core/SegmentedControl";
import { Step, Stepper } from "@astryxdesign/core/Stepper";
import { Text } from "@astryxdesign/core/Text";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useMemo, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { evidenceLabel } from "../controls/evidenceType";
import { ActivateFrameworksDialog } from "../framework-packs/ActivateFrameworksDialog";
import { problemText } from "../framework-packs/ImportPackDrawer";
import { packKeys, packsQuery } from "../framework-packs/queries";
import { activatePacks, packKey, parsePackKey, type PackSummary } from "../framework-packs/transport";
import { isScopeFailure } from "../framework-packs/useFrameworkPacks";
import { workspaceHref } from "../routes/paths";
import { ApiError } from "../shared/apiError";
import { createRequestId } from "../shared/requestId";
import { withRequestTimeout } from "../shared/timeouts";
import { useIsNarrow } from "../ui/breakpoints";
import { useActionToast } from "../ui/feedback";
import { Actions, ContentStack, DividerRows, InlineRow, ItemLines, TightStack } from "../ui/layout";
import { Mark } from "../ui/marks/Mark";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { PersonPicker } from "../ui/pickers/PersonPicker";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { WrittenText } from "../ui/WrittenText";
import { libraryQuery, ownerQuery, starterKeys } from "./queries";
import { STARTER_STEPS, type StarterStep } from "./starterRoute";
import { StarterReview } from "./StarterReview";
import { useLeaveOnceClosed } from "./useLeaveOnceClosed";
import {
  adopt, applyMappingUpdate, importControlList, libraryPackKey, offeredEntries,
  type ControlListFormat, type ControlListProblem, type MappingUpdate, type OfferedEntry, type StarterLibrary,
} from "./transport";

type Mode = "starter" | "import";

const intervalText: Record<OfferedEntry["reviewInterval"], string> = {
  monthly: "Suggested review: monthly",
  quarterly: "Suggested review: quarterly",
  half_yearly: "Suggested review: every six months",
  yearly: "Suggested review: yearly",
};

const listProblemText: Record<ControlListProblem["code"], string> = {
  ...problemText,
  malformed_file: "The file is not valid JSON in the control list format",
  malformed_row: "Row does not have the title, objective, scope, review interval and requirements columns",
};

const stepLabels: Record<StarterStep, string> = { frameworks: "Frameworks", controls: "Controls", owner: "Owner", review: "Review" };
const FIRST_STEP: StarterStep = "frameworks";

/** "1 control" or "3 controls". */
function controlCount(count: number): string {
  return count === 1 ? "1 control" : `${count} controls`;
}

/** Conflicts that a retry with the same request cannot clear: the library or workspace moved on. */
const staleSelection: Record<string, string> = {
  library_changed: "The starter set changed since you opened it. Nothing was created. Review the selection and create again.",
  entry_unavailable: "Some of these controls were added in the meantime. Nothing was created. Review the selection and create again.",
  pack_inactive: "A framework you chose is no longer active. Nothing was created. Check the frameworks and continue.",
};

type CodeGroup = { name: string; codes: string[] };

/** Requirement codes grouped under the name of their framework, in library order. */
function groupCodes(library: StarterLibrary, requirements: { framework: string; edition: string; identifier: string }[]): CodeGroup[] {
  const groups: CodeGroup[] = [];
  for (const requirement of requirements) {
    const key = libraryPackKey(requirement);
    const name = library.packs.find((pack) => libraryPackKey(pack) === key)?.name ?? requirement.framework;
    const group = groups.find((item) => item.name === name);
    if (group) group.codes.push(requirement.identifier);
    else groups.push({ name, codes: [requirement.identifier] });
  }
  return groups;
}

function CodeGroups({ groups }: { groups: CodeGroup[] }) {
  return groups.map((group) => (
    <WrittenText key={group.name} type="supporting">{group.name}: {group.codes.join(", ")}</WrittenText>
  ));
}

type Created = { count: number; packKeys: string[]; controlIds: string[] };

/**
 * The starter controls flow: choose and activate frameworks, choose the controls, choose the owner, then review
 * what was added. The screen that hosts it holds whether it is open and the step it opens on; the flow itself
 * changes no address, because every address change re-verifies the session and rebuilds the screen, which would
 * drop what was chosen and the opener's place.
 */
export default function StarterControlsDrawer({ access, search, openOn, entryId, onClose, onNavigateSearch, onAccessChange }: {
  access: WorkspaceAccess;
  /** The current view's search; a requirement view's `pack` parameter starts that framework chosen. */
  search: string;
  /** The step the flow opens on, or undefined while it is closed. */
  openOn: StarterStep | undefined;
  /**
   * A starter control to open the flow on. The flow offers only this entry, selects it and decides nothing about the
   * others; when it is no longer offered, the flow says so and offers nothing else.
   */
  entryId?: string;
  /** Called when the flow closes; `created` is set when it added controls, so the screen behind can reload. */
  onClose: (result: { created: boolean; controlIds: string[] }) => void;
  onNavigateSearch: (nextSearch: string, options?: { replace?: boolean }) => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const isOpen = openOn !== undefined;
  const [current, setCurrent] = useState<StarterStep>(openOn ?? FIRST_STEP);
  const narrow = useIsNarrow();
  const toast = useActionToast();
  const queryClient = useQueryClient();
  const [mode, setMode] = useState<Mode>("starter");
  const [packs, setPacks] = useState<string[]>([]);
  const [entryIds, setEntryIds] = useState<string[]>();
  const [owner, setOwner] = useState(access.memberId);
  const [format, setFormat] = useState<ControlListFormat>("csv");
  const [file, setFile] = useState<File | null>(null);
  const [problems, setProblems] = useState<ControlListProblem[]>([]);
  const [error, setError] = useState("");
  const [reviewingMappings, setReviewingMappings] = useState(false);
  const [updateIds, setUpdateIds] = useState<string[]>([]);
  /** The frameworks the open confirmation is about, kept as they were when it opened: they are active once it succeeds. */
  const [confirming, setConfirming] = useState<string[]>();
  const [created, setCreated] = useState<Created>();
  const requestId = useRef(createRequestId());
  const updateRequestIds = useRef(new Map<string, string>());
  const activationRequestIds = useRef(new Map<string, string>());
  const seeded = useRef(false);
  /** The frameworks chosen when the flow opened, to tell whether anything was chosen since. */
  const [initialPacks, setInitialPacks] = useState<string[]>([]);
  /** The controls selected when the flow opened on one starter control, to tell whether the selection changed since. */
  const [initialEntryIds, setInitialEntryIds] = useState<string[]>();
  const stepHeading = useRef<HTMLHeadingElement>(null);
  /** The step whose heading has had focus, so only a move to another step takes it. */
  const announcedStep = useRef<StarterStep>(openOn ?? FIRST_STEP);

  const libraryRead = useQuery({ ...libraryQuery(access), enabled: isOpen });
  const library = libraryRead.data;
  const ownerRead = useQuery({ ...ownerQuery(access, owner), enabled: isOpen && owner !== "" });

  /** A workspace that no longer allows this view hands the person to the shared access path. Returns whether it did. */
  function rejectScope(failure: unknown) {
    if (!isScopeFailure(failure)) return false;
    onAccessChange(failure instanceof ApiError ? failure : undefined);
    return true;
  }

  const scopeFailure = libraryRead.error && isScopeFailure(libraryRead.error) ? libraryRead.error : undefined;
  const failureHandler = useRef(onAccessChange);
  failureHandler.current = onAccessChange;
  useEffect(() => {
    if (scopeFailure) failureHandler.current(scopeFailure instanceof ApiError ? scopeFailure : undefined);
  }, [scopeFailure]);

  // Each time the flow opens it starts on the step it was opened on.
  useEffect(() => {
    if (openOn) {
      setCurrent(openOn);
      announcedStep.current = openOn;
    }
  }, [openOn]);

  // The frameworks that are active when the flow opens start chosen, and so is the one a requirement view opened it from.
  // A flow opened on one starter control starts with that control selected, if it is still offered.
  useEffect(() => {
    if (!isOpen) {
      seeded.current = false;
      return;
    }
    if (!library || seeded.current) return;
    seeded.current = true;
    const opened = parsePackKey(new URLSearchParams(search).get("pack"));
    const start = opened?.origin === "shipped" ? libraryPackKey(opened) : undefined;
    const chosen = library.packs.filter((pack) => pack.active || libraryPackKey(pack) === start).map(libraryPackKey);
    setPacks(chosen);
    setInitialPacks(chosen);
    const initialOffered = offeredEntries(library, chosen);
    const scopedOffered = entryId === undefined ? initialOffered : initialOffered.filter((entry) => entry.id === entryId);
    const hasInitialEntry = Boolean(entryId && initialOffered.some((entry) => entry.id === entryId));
    const initialSelected = hasInitialEntry
      ? [entryId!]
      : scopedOffered.filter((entry) => entry.status !== "not_adopted").map((entry) => entry.id);
    if (hasInitialEntry && entryId) {
      requestId.current = createRequestId();
      setEntryIds([entryId]);
      setInitialEntryIds([entryId]);
    }
    const target = openOn ?? FIRST_STEP;
    if (target !== FIRST_STEP && chosen.length === 0) {
      setCurrent(FIRST_STEP);
    } else if (target === "owner" && initialSelected.length === 0) {
      setCurrent("controls");
    }
    setUpdateIds(library.mappingUpdates.map((update) => update.controlId));
  }, [isOpen, library, search, entryId, openOn]);

  const offered = useMemo(() => {
    if (!library) return [];
    const entries = offeredEntries(library, packs);
    return entryId === undefined ? entries : entries.filter((entry) => entry.id === entryId);
  }, [library, packs, entryId]);
  const selectedIds = entryIds !== undefined
    ? entryIds.filter((id) => offered.some((entry) => entry.id === id))
    : offered.filter((entry) => entry.status !== "not_adopted").map((entry) => entry.id);
  const chosenPacks = library?.packs.filter((pack) => packs.includes(libraryPackKey(pack))) ?? [];
  const toActivate = chosenPacks.filter((pack) => !pack.active);
  const adoptedCount = library?.entries.filter((entry) => entry.status === "adopted").length ?? 0;
  const packNames = chosenPacks.map((pack) => pack.name);
  const mappingUpdates = library?.mappingUpdates ?? [];
  const updateFrameworks = library
    ? [...new Set(mappingUpdates.flatMap((update) => groupCodes(library, update.requirements).map((group) => group.name)))]
    : [];

  // A step past the first needs a chosen framework, and the owner step needs at least one selected control.
  const step: StarterStep = current !== FIRST_STEP && library && chosenPacks.length === 0
    ? FIRST_STEP
    : current === "owner" && library && selectedIds.length === 0
      ? "controls"
      : current;
  const stepIndex = STARTER_STEPS.indexOf(step);
  const coverageRead = useQuery({ ...packsQuery(access), enabled: isOpen && step === "review" });

  // Moving to another step moves focus to its heading, so the step is announced. Opening on a step does not.
  useEffect(() => {
    if (!isOpen || announcedStep.current === step) return;
    announcedStep.current = step;
    const frame = window.requestAnimationFrame(() => stepHeading.current?.focus());
    return () => window.cancelAnimationFrame(frame);
  }, [isOpen, step]);

  function changed() {
    requestId.current = createRequestId();
    setError("");
  }

  function goTo(next: StarterStep) {
    setCurrent(next);
  }

  /** Puts the flow back as it was before it opened. */
  function reset() {
    setReviewingMappings(false);
    setFormat("csv");
    setProblems([]);
    setFile(null);
    setError("");
    setConfirming(undefined);
    setEntryIds(undefined);
    setInitialEntryIds(undefined);
    setOwner(access.memberId);
    setCreated(undefined);
    setMode("starter");
    activate.reset();
    setCurrent(FIRST_STEP);
  }

  /** Leaves the flow. `viewedControls` is set when the person goes on to the controls themselves. */
  function close(options: { viewedControls?: boolean; added?: boolean } = {}) {
    if (created && !options.viewedControls) {
      toast.done(`${controlCount(created.count)} created from the starter set.`, { href: workspaceHref("controls") });
    }
    const addedControls = created !== undefined || options.added === true;
    const controlIds = created?.controlIds ?? [];
    reset();
    onClose({ created: addedControls, controlIds });
  }

  function openControls() {
    close({ viewedControls: true });
    onNavigateSearch("?view=controls");
  }

  const leave = useLeaveOnceClosed({ isOpen, close: () => close(), onNavigateSearch });

  function codesFor(entry: OfferedEntry) {
    if (!library) return [];
    return groupCodes(library, entry.mappings.filter((mapping) => packs.includes(libraryPackKey(mapping)))
      .flatMap((mapping) => mapping.requirements.map((identifier) => ({ ...mapping, identifier }))));
  }

  /** The frameworks just activated go into the pack list; the library derives which are active from the same change. */
  const activate = useMutation({
    mutationFn: (chosen: LibraryPackChoice[]) => activatePacks(access, chosen, activationRequestIds.current, withRequestTimeout()),
    onSuccess: async (activated) => {
      queryClient.setQueryData<PackSummary[]>(packKeys.list(access), (current) =>
        current?.map((candidate) => activated.find((pack) => packKey(pack) === packKey(candidate)) ?? candidate));
      await queryClient.invalidateQueries({ queryKey: starterKeys.library(access), exact: true });
    },
    onError: (failure) => {
      void queryClient.invalidateQueries({ queryKey: starterKeys.library(access), exact: true });
      void queryClient.invalidateQueries({ queryKey: packKeys.list(access), exact: true });
      rejectScope(failure);
    },
  });

  /** Step 1's one write: activates the chosen frameworks that are not active yet, then moves on to the controls. */
  function activateChosen() {
    activate.mutate(toActivate.map((pack) => ({ origin: "shipped" as const, framework: pack.framework, edition: pack.edition })), {
      onSuccess: () => {
        setConfirming(undefined);
        setInitialPacks(packs);
        setEntryIds(undefined);
        setInitialEntryIds(undefined);
        changed();
        goTo("controls");
      },
    });
  }

  /** What an adoption or import changes on the server: how many requirements have a control, and the library's states. */
  function refreshAfterCreating() {
    void queryClient.invalidateQueries({ queryKey: packKeys.list(access), exact: true });
    void queryClient.invalidateQueries({ queryKey: starterKeys.library(access), exact: true });
  }

  const create = useMutation({
    mutationFn: () => adopt(access, {
      libraryVersion: library!.version, packs, entryIds: selectedIds, ownerMemberId: owner, requestId: requestId.current,
      shownEntryIds: entryId === undefined ? undefined : offered.map((entry) => entry.id),
    }, withRequestTimeout()),
    onSuccess: (adoption) => {
      setCreated({ count: adoption.created.length, packKeys: [...packs], controlIds: adoption.created.map((control) => control.controlId) });
      refreshAfterCreating();
      goTo("review");
    },
    onError: (failure) => {
      if (rejectScope(failure)) return;
      const stale = failure instanceof ApiError && failure.status === 409 && failure.code ? staleSelection[failure.code] : undefined;
      if (stale) {
        requestId.current = createRequestId();
        void queryClient.invalidateQueries({ queryKey: starterKeys.library(access), exact: true });
        goTo("frameworks");
        setError(stale);
      } else {
        setError("Could not create the controls. Nothing was created. Try again.");
      }
    },
  });

  const addMappings = useMutation({
    mutationFn: async () => {
      const chosen = mappingUpdates.filter((update) => updateIds.includes(update.controlId));
      let added = 0;
      try {
        for (const update of chosen) {
          const id = updateRequestIds.current.get(update.controlId) ?? createRequestId();
          updateRequestIds.current.set(update.controlId, id);
          try {
            await applyMappingUpdate(access, update, {
              libraryVersion: library!.version, requirements: update.requirements, requestId: id,
            }, withRequestTimeout());
          } catch (failure) {
            if (failure instanceof ApiError && failure.status === 409) updateRequestIds.current.delete(update.controlId);
            throw failure;
          }
          updateRequestIds.current.delete(update.controlId);
          added += 1;
        }
      } catch (failure) {
        throw new MappingsPartlyAdded(added, chosen.length, failure);
      }
      return added;
    },
    onSuccess: (added) => {
      toast.done(added === 1 ? "Mappings added to 1 control." : `Mappings added to ${added} controls.`);
      setReviewingMappings(false);
      refreshAfterCreating();
    },
    onError: (failure) => {
      if (!(failure instanceof MappingsPartlyAdded)) return;
      if (rejectScope(failure.reason)) return;
      setError(failure.added === 0
        ? "Could not add the mappings. No control was changed. Try again."
        : `Mappings were added to ${failure.added} of ${failure.total} controls. Try again for the rest.`);
      if (failure.added > 0) refreshAfterCreating();
    },
  });

  const runImport = useMutation({
    mutationFn: async () => importControlList(access, {
      format, content: await file!.text(), ownerMemberId: owner, requestId: requestId.current,
    }, withRequestTimeout()),
    onSuccess: (result) => {
      if ("problems" in result) {
        setProblems(result.problems);
        requestId.current = createRequestId();
        return;
      }
      toast.done(`${result.adoption.created.length} controls imported.`, { href: workspaceHref("controls") });
      refreshAfterCreating();
      close({ viewedControls: true, added: true });
    },
    onError: (failure) => {
      if (rejectScope(failure)) return;
      setError(failure instanceof ApiError && failure.status === 413
        ? "The file is larger than this server accepts. Nothing was imported. Split it into smaller files."
        : "Could not import the list. Nothing was created. Try again.");
    },
  });

  const busy = activate.isPending || create.isPending || addMappings.isPending || runImport.isPending;

  const ownerPicker = (
    <PersonPicker access={access} role="operator" label="Owner" value={owner}
      description="Owns every created control. You can change owners on each control later."
      knownPeople={ownerRead.data ? [ownerRead.data] : undefined}
      onChange={(value) => { setOwner(value); changed(); }} onAuthFailure={onAccessChange} isRequired isDisabled={busy} />
  );

  const reviewPacks = (coverageRead.data ?? []).filter((pack) => (created?.packKeys ?? packs).includes(libraryPackKey(pack)));

  const starterContent = !library ? (
    libraryRead.isError ? (
      <Banner status="error" role="alert" title="Could not load the starter set."
        endContent={<Button label="Retry" variant="secondary" onClick={() => void libraryRead.refetch()} />} />
    ) : (
      <RegionSkeleton label="Loading the starter set" rows={2} />
    )
  ) : reviewingMappings ? (
    <ContentStack>
      <Text as="p">
        Adds the mappings the starter set has for {updateFrameworks.join(" and ")} to controls you adopted earlier.
        Each control gets a new revision; its text, owner and review date stay as they are.
      </Text>
      <InlineRow>
        <Text role="status" hasTabularNumbers>{updateIds.length} of {mappingUpdates.length} selected</Text>
        <Button label="Select all" variant="ghost" isDisabled={busy || mappingUpdates.length === 0 || updateIds.length === mappingUpdates.length}
          onClick={() => setUpdateIds(mappingUpdates.map((update) => update.controlId))} />
        <Button label="Clear" variant="ghost" isDisabled={busy || updateIds.length === 0} onClick={() => setUpdateIds([])} />
      </InlineRow>
      <CheckboxList label="Controls already in this workspace" isLabelHidden value={updateIds} hasDividers isDisabled={busy}
        onChange={setUpdateIds}>
        {mappingUpdates.map((update: MappingUpdate) => (
          <CheckboxListItem key={update.controlId} value={update.controlId} label={update.title}
            description={<TightStack><CodeGroups groups={groupCodes(library, update.requirements)} /></TightStack>} />
        ))}
      </CheckboxList>
    </ContentStack>
  ) : (
    <ContentStack>
      <Stepper activeStep={stepIndex} label="Add starter controls" orientation={narrow ? "vertical" : "horizontal"}
        onStepClick={(index) => { if (index < stepIndex && step !== "review") goTo(STARTER_STEPS[index]!); }}>
        {STARTER_STEPS.map((name, index) => (
          <Step key={name} step={index} label={stepLabels[name]} isDisabled={index > stepIndex} />
        ))}
      </Stepper>
      <Heading level={3} ref={stepHeading} tabIndex={-1}>
        {`Step ${stepIndex + 1} of ${STARTER_STEPS.length}: ${stepLabels[step]}`}
      </Heading>
      {step === "frameworks" && (
        <CheckboxList label="Frameworks" value={packs} isDisabled={busy}
          description="Controls are mapped to the requirements of the frameworks you choose. One that is not active yet is activated when you continue."
          onChange={(value) => { setPacks(value); setEntryIds(undefined); changed(); }}>
          {library.packs.map((pack) => (
            <CheckboxListItem key={libraryPackKey(pack)} value={libraryPackKey(pack)} label={<Mark kind="framework" id={pack.framework} inline>{pack.name}</Mark>}
              description={pack.active ? "Active" : "Not active yet"} />
          ))}
        </CheckboxList>
      )}
      {step === "frameworks" && mappingUpdates.length > 0 && (
        <TightStack>
          <Text as="p">
            {mappingUpdates.length === 1 ? "1 control already in this workspace" : `${mappingUpdates.length} controls already in this workspace`}
            {" "}can also be mapped to {updateFrameworks.join(" and ")}.
          </Text>
          <Text color="secondary">Each one gets a new revision with the added mappings. Its text stays as it is.</Text>
          <Actions>
            <Button label="Review mappings" variant="secondary" isDisabled={busy}
              onClick={() => { setReviewingMappings(true); setError(""); }} />
          </Actions>
        </TightStack>
      )}
      {step === "controls" && (
        <ContentStack>
          <InlineRow>
            <Text role="status" hasTabularNumbers>{selectedIds.length} of {offered.length} selected</Text>
            <Button label="Select all" variant="ghost" isDisabled={busy || offered.length === 0 || selectedIds.length === offered.length}
              onClick={() => { setEntryIds(offered.map((entry) => entry.id)); changed(); }} />
            <Button label="Clear" variant="ghost" isDisabled={busy || selectedIds.length === 0}
              onClick={() => { setEntryIds([]); changed(); }} />
          </InlineRow>
          {offered.length === 0 ? (
            entryId === undefined ? (
              <EmptyState headingLevel={3} title="Nothing left to add"
                description="Every starter control for these frameworks is already in this workspace." />
            ) : (
              <EmptyState headingLevel={3} title="No longer offered"
                description="This starter control was added since the page loaded, or its framework is no longer chosen. Close this to see the current list." />
            )
          ) : (
            <>
              <Text color="secondary">{library.note}</Text>
              {entryId === undefined && adoptedCount > 0 && (
                <Text color="secondary">
                  {adoptedCount === 1 ? "1 starter control is already in this workspace and is not offered again."
                    : `${adoptedCount} starter controls are already in this workspace and are not offered again.`}
                </Text>
              )}
              <CheckboxList label="Starter controls" isLabelHidden value={selectedIds} hasDividers isDisabled={busy}
                onChange={(value) => { setEntryIds(value); changed(); }}>
                {offered.map((entry) => (
                  <CheckboxListItem key={entry.id} value={entry.id} label={entry.title}
                    description={(
                      <TightStack>
                        <Text color="secondary">{entry.objective}</Text>
                        <Text type="supporting">
                          {[intervalText[entry.reviewInterval], evidenceLabel(entry.evidence),
                            entry.status === "not_adopted" ? "Not adopted before" : ""].filter(Boolean).join(" · ")}
                        </Text>
                        <CodeGroups groups={codesFor(entry)} />
                      </TightStack>
                    )} />
                ))}
              </CheckboxList>
            </>
          )}
        </ContentStack>
      )}
      {step === "owner" && (
        <ContentStack>
          {ownerPicker}
          <Text as="p">
            Creates {controlCount(selectedIds.length)} mapped to {packNames.join(" and ")}.
            {offered.length - selectedIds.length === 1
              ? " The one you did not select is recorded as not adopted, so its requirements stay visible as gaps."
              : offered.length > selectedIds.length
                ? ` The ${offered.length - selectedIds.length} you did not select are recorded as not adopted, so their requirements stay visible as gaps.`
                : ""}
          </Text>
        </ContentStack>
      )}
      {step === "review" && (
        <StarterReview created={created} owner={ownerRead.data} packs={reviewPacks} onLeave={leave}
          isLoading={coverageRead.isFetching} hasFailed={coverageRead.isError} onRetry={() => void coverageRead.refetch()} />
      )}
    </ContentStack>
  );

  const importContent = (
    <ContentStack>
      <RadioList label="File format" value={format} orientation="horizontal" isDisabled={busy}
        onChange={(value) => {
          const next: ControlListFormat = value === "json" ? "json" : "csv";
          if (next === format) return;
          setFormat(next);
          setFile(null);
          setProblems([]);
          changed();
        }}>
        <RadioListItem value="csv" label="CSV" />
        <RadioListItem value="json" label="JSON" />
      </RadioList>
      <FileInput key={format} label="File" value={file} isDisabled={busy}
        accept={format === "csv" ? ".csv,text/csv" : ".json,application/json"}
        description={format === "csv"
          ? "Columns: title, objective, scope, review interval (monthly, quarterly, half-yearly or yearly), requirement codes separated by semicolons. A header row is optional."
          : "An object with formatVersion 1 and a controls list."}
        onChange={(value) => { setFile(Array.isArray(value) ? value[0] ?? null : value); setProblems([]); changed(); }} />
      {ownerPicker}
      {problems.length > 0 && (
        <Banner status="error" role="alert"
          title={`${problems.length} ${problems.length === 1 ? "problem" : "problems"} found. Nothing was imported.`}
          collapsible={false}>
          <DividerRows kind="log" aria-label="Problems">
            {problems.map((problem, index) => {
              const place = [problemPlace(problem), problem.identifier ?? ""].filter(Boolean).join(" · ");
              return (
                <ItemLines
                  key={index}
                  lead={<Text>{listProblemText[problem.code]}</Text>}
                  supporting={place || undefined}
                />
              );
            })}
          </DividerRows>
        </Banner>
      )}
    </ContentStack>
  );

  function problemPlace(problem: ControlListProblem) {
    if (!problem.line) return "";
    return format === "json" && problem.code !== "malformed_file" ? `Control ${problem.line}` : `Line ${problem.line}`;
  }

  const missing = mode === "import"
    ? (!file ? "Choose a file to import." : !owner ? "Choose an owner." : "")
    : reviewingMappings ? (updateIds.length === 0 ? "Select at least one control." : "")
    : step === "frameworks" ? (packs.length === 0 ? "Choose at least one framework." : "")
      : step === "controls" ? (
        offered.length === 0
          ? (entryId === undefined ? "Nothing left to add." : "This starter control is no longer offered.")
          : selectedIds.length === 0 ? "Select at least one control." : ""
      )
        : step === "owner" ? (selectedIds.length === 0 ? "Select at least one control." : !owner ? "Choose an owner." : "") : "";
  const ready = mode === "import" || library !== undefined;
  const choseOtherFrameworks = packs.length !== initialPacks.length || packs.some((key) => !initialPacks.includes(key));
  const choseOtherControls = entryIds !== undefined
    && (initialEntryIds === undefined || entryIds.length !== initialEntryIds.length || entryIds.some((id) => !initialEntryIds.includes(id)));
  /** Anything chosen since the flow opened; closing then asks before discarding it. The review has nothing left to discard. */
  const isDirty = created === undefined && (mode === "import"
    ? file !== null || owner !== access.memberId
    : choseOtherFrameworks || choseOtherControls || owner !== access.memberId);
  const reviewing = mode === "starter" && !reviewingMappings && step === "review";

  const action = mode === "import" ? { label: "Import controls", run: () => runImport.mutate() }
    : reviewingMappings ? { label: "Add mappings", run: () => addMappings.mutate() }
      : step === "frameworks" ? { label: "Continue", run: () => (toActivate.length > 0 ? setConfirming(toActivate.map((pack) => pack.name)) : goTo("controls")) }
        : step === "controls" ? { label: "Continue", run: () => goTo("owner") }
          : step === "owner" ? { label: selectedIds.length === 0 ? "Create controls" : `Create ${controlCount(selectedIds.length)}`, run: () => create.mutate() }
            : { label: "Open controls", run: openControls };
  const backTo: StarterStep | undefined = step === "controls" ? "frameworks" : step === "owner" ? "controls" : undefined;
  const stepping = mode === "starter" && !reviewingMappings && step === "controls";
  return (
    <>
      <FormDrawer isOpen={isOpen} title="Add starter controls" size="wide"
        subtitle="Every control can be edited afterwards."
        cancelLabel={reviewing ? "Close" : "Cancel"}
        isDirty={isDirty} onClose={() => close()} onSubmit={action.run} submitLabel={action.label} isSubmitting={busy}
        isSubmitDisabled={missing !== "" || !ready || (stepping && offered.length === 0)}
        disabledReason={ready && missing ? missing : undefined} error={error || undefined}
        secondaryActions={mode === "starter" && (reviewingMappings || backTo) ? (
          <Button label="Back" variant="ghost" isDisabled={busy}
            onClick={() => { if (reviewingMappings) setReviewingMappings(false); else if (backTo) goTo(backTo); }} />
        ) : undefined}>
        {!reviewing && (
          <SegmentedControl label="Start from" value={mode} isDisabled={busy}
            onChange={(value) => { setMode(value === "import" ? "import" : "starter"); changed(); }}>
            <SegmentedControlItem value="starter" label="Starter set" />
            <SegmentedControlItem value="import" label="Import a list" />
          </SegmentedControl>
        )}
        {mode === "starter" ? starterContent : importContent}
      </FormDrawer>
      <OverlayPresence value={confirming ?? null}>
        {(activeNames) => (
          <ActivateFrameworksDialog names={activeNames} isBusy={activate.isPending}
            error={activate.isError && !isScopeFailure(activate.error) ? "Could not activate every framework. Nothing else was changed." : undefined}
            onConfirm={activateChosen} onCancel={() => { setConfirming(undefined); activate.reset(); }} />
        )}
      </OverlayPresence>
    </>
  );
}

type LibraryPackChoice = { origin: "shipped"; framework: string; edition: string };

/** A mapping update that stopped partway: how many controls were done, of how many, and why it stopped. */
class MappingsPartlyAdded extends Error {
  constructor(readonly added: number, readonly total: number, readonly reason: unknown) {
    super("Mappings were not added to every control");
  }
}
