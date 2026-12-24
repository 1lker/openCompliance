import { useTranslation } from "react-i18next";
import { translate } from "../i18n/controlsFrameworks";
import { formatCount } from "../ui/format";
import { frameworkGroup } from "../framework-packs/frameworkFamilies";
import { Button } from "@astryxdesign/core/Button";
import { CheckboxList, CheckboxListItem } from "@astryxdesign/core/CheckboxList";
import { Step, Stepper } from "@astryxdesign/core/Stepper";
import { Text } from "@astryxdesign/core/Text";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useMemo, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { connectorCoverageKeys } from "../connector-coverage/queries";
import { evidenceTypeLabel } from "../controls/evidenceType";
import { invalidateControlData } from "../controls/useControlRegister";
import { ActivateFrameworksDialog } from "../framework-packs/ActivateFrameworksDialog";
import { packKeys, packsQuery } from "../framework-packs/queries";
import { activatePacks, packKey, parsePackKey, type PackSummary } from "../framework-packs/transport";
import { isScopeFailure } from "../framework-packs/useFrameworkPacks";
import { workspaceHref } from "../routes/paths";
import { ApiError } from "../shared/apiError";
import { createRequestId } from "../shared/requestId";
import { withRequestTimeout } from "../shared/timeouts";
import { useActionToast } from "../ui/feedback";
import { ContentStack, EmptyState, InlineFacts, InlineRow, PageFailure, RowWithAction, TightStack } from "../ui/layout";
import { packListName } from "../framework-packs/frameworkFamilies";
import { Mark } from "../ui/marks/Mark";
import { FormSection } from "../ui/forms/FormSection";
import { FormDrawer, FormDrawerHeaderContent } from "../ui/overlay/FormDrawer";
import { OverlayPresence, useOverlayPresence } from "../ui/overlay/OverlayPresence";
import { PersonPicker } from "../ui/pickers/PersonPicker";
import { setElementScrollTop } from "../ui/scrollRestore";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { WrittenText } from "../ui/WrittenText";
import { ControlListImport } from "./ControlListImport";
import { libraryQuery, ownerQuery, starterKeys } from "./queries";
import { STARTER_STEPS, type StarterOpenTarget, type StarterStep } from "./starterRoute";
import { StarterReview } from "./StarterReview";
import { useLeaveOnceClosed } from "./useLeaveOnceClosed";
import {
  adopt, applyMappingUpdate, coveredByOwnControl, importControlList, initiallySelected, libraryPackKey, offeredEntries,
  type ControlListFormat, type ControlListProblem, type MappingUpdate, type OfferedEntry, type StarterLibrary,
} from "./transport";
import { CONTROL_OWNER } from "../shared/ownerEligibility";
import { MissingNote, useMissingInput } from "../ui/forms/useMissingInput";

type Mode = "starter" | "import";

const intervalText: Record<OfferedEntry["reviewInterval"], string> = {
  get monthly() { return translate("monthlyReview"); },
  get quarterly() { return translate("quarterlyReview"); },
  get half_yearly() { return translate("halfYearlyReview"); },
  get yearly() { return translate("yearlyReview"); },
};

const stepLabels: Record<StarterStep, string> = { get frameworks() { return translate("frameworks"); }, get controls() { return translate("controls"); }, get owner() { return translate("owner"); }, get review() { return translate("created"); } };
const FIRST_STEP: StarterStep = "frameworks";

/** "1 control" or "3 controls". */
function controlCount(count: number): string {
  return translate("controlCount", { count, value: formatCount(count) });
}

/** Joins one or more names as "A", "A and B", or "A, B and C". */
function formatNameList(names: readonly string[]): string {
  if (names.length <= 1) return names[0] ?? "";
  if (names.length === 2) return translate("joinNames", { value: names[0], second: names[1] });
  return translate("joinNames", { value: names.slice(0, -1).join(", "), second: names[names.length - 1] });
}

/** Conflicts that a retry with the same request cannot clear: the library or workspace moved on. */
const staleSelection: Record<string, string> = {
  get library_changed() { return translate("theStarterSetChangedSinceYouOpenedIt"); },
  get entry_unavailable() { return translate("someOfTheseControlsWereAddedInThe"); },
  get pack_inactive() { return translate("aFrameworkYouChoseIsNoLongerActive"); },
};

type CodeGroup = { name: string; codes: string[] };

/** Requirement codes grouped under the name of their framework, in library order. */
function groupCodes(library: StarterLibrary, requirements: { framework: string; edition: string; identifier: string }[]): CodeGroup[] {
  const groups: CodeGroup[] = [];
  for (const requirement of requirements) {
    const key = libraryPackKey(requirement);
    const pack = library.packs.find((candidate) => libraryPackKey(candidate) === key);
    // A framework shipped in parts (SOC 2) is one group under its name.
    const name = pack ? frameworkGroup(pack.framework, pack.name).name : requirement.framework;
    const group = groups.find((item) => item.name === name);
    if (group) group.codes.push(requirement.identifier);
    else groups.push({ name, codes: [requirement.identifier] });
  }
  return groups;
}

function CodeGroups({ groups }: { groups: CodeGroup[] }) {
  return groups.map((group) => (
    <WrittenText key={group.name} color="secondary">{group.name}: {group.codes.join(", ")}</WrittenText>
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
  /** The step or mode the flow opens on, or undefined while it is closed. */
  openOn: StarterOpenTarget | undefined;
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
  const { t } = useTranslation("controls-frameworks");
  const isOpen = openOn !== undefined;
  const { isOpen: effectiveOpen } = useOverlayPresence(isOpen);
  const initialMode: Mode = openOn === "import" ? "import" : "starter";
  const initialStep: StarterStep = openOn && openOn !== "import" && openOn !== "mappings" ? openOn : FIRST_STEP;
  const [current, setCurrent] = useState<StarterStep>(initialStep);
  const toast = useActionToast();
  const queryClient = useQueryClient();
  const [mode, setMode] = useState<Mode>(initialMode);
  const [packs, setPacks] = useState<string[]>([]);
  const [entryIds, setEntryIds] = useState<string[]>();
  const [owner, setOwner] = useState(access.memberId);
  const [format, setFormat] = useState<ControlListFormat>("csv");
  const [file, setFile] = useState<File | null>(null);
  const [problems, setProblems] = useState<ControlListProblem[]>([]);
  const [error, setError] = useState("");
  const [reviewingMappings, setReviewingMappings] = useState(openOn === "mappings");
  const [updateIds, setUpdateIds] = useState<string[]>([]);
  /** The frameworks the open confirmation is about, kept as they were when it opened: they are active once it succeeds. */
  const [confirming, setConfirming] = useState<string[]>();
  const [created, setCreated] = useState<Created>();
  const requestId = useRef(createRequestId());
  const updateRequestIds = useRef(new Map<string, string>());
  const activationRequestIds = useRef(new Map<string, string>());
  const seeded = useRef(false);
  const [isSeeded, setIsSeeded] = useState(false);
  /** The frameworks chosen when the flow opened, to tell whether anything was chosen since. */
  const [initialPacks, setInitialPacks] = useState<string[]>([]);
  /** The controls selected when the flow opened on one starter control, to tell whether the selection changed since. */
  const [initialEntryIds, setInitialEntryIds] = useState<string[]>();
  const stepHeading = useRef<HTMLHeadingElement>(null);
  /** The step whose heading has had focus, so only a move to another step takes it. */
  const announcedStep = useRef<StarterStep>(initialStep);

  const libraryRead = useQuery({ ...libraryQuery(access), enabled: effectiveOpen && mode === "starter" });
  const library = libraryRead.data;
  const ownerRead = useQuery({ ...ownerQuery(access, owner), enabled: effectiveOpen && owner !== "" });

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

  // Each time the flow opens it starts on the step or mode it was opened on.
  useEffect(() => {
    if (openOn === "import") {
      setMode("import");
      setReviewingMappings(false);
      setCurrent(FIRST_STEP);
      announcedStep.current = FIRST_STEP;
    } else if (openOn === "mappings") {
      setMode("starter");
      setReviewingMappings(true);
      setCurrent(FIRST_STEP);
      announcedStep.current = FIRST_STEP;
    } else if (openOn) {
      setMode("starter");
      setReviewingMappings(false);
      setCurrent(openOn);
      announcedStep.current = openOn;
    }
  }, [openOn]);

  // The frameworks that are active when the flow opens start chosen, and so is the one a requirement view opened it from.
  // A flow opened on one starter control starts with that control selected, if it is still offered.
  useEffect(() => {
    if (!isOpen) {
      seeded.current = false;
      setIsSeeded(false);
      return;
    }
    if (!library || seeded.current) return;
    seeded.current = true;
    setIsSeeded(true);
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
      : initiallySelected(library, scopedOffered, chosen);
    if (hasInitialEntry && entryId) {
      requestId.current = createRequestId();
      setEntryIds([entryId]);
      setInitialEntryIds([entryId]);
    }
    const target: StarterStep = openOn && openOn !== "import" && openOn !== "mappings" ? openOn : FIRST_STEP;
    if (target !== FIRST_STEP && chosen.length === 0) {
      setCurrent(FIRST_STEP);
    } else if (target === "owner" && initialSelected.length === 0) {
      setCurrent("controls");
    }
    setUpdateIds(library.mappingUpdates.map((update) => update.controlId));
    if (openOn === "mappings" && library.mappingUpdates.length === 0) {
      setReviewingMappings(false);
    }
  }, [isOpen, library, search, entryId, openOn]);

  const offered = useMemo(() => {
    if (!library) return [];
    const entries = offeredEntries(library, packs);
    return entryId === undefined ? entries : entries.filter((entry) => entry.id === entryId);
  }, [library, packs, entryId]);
  const selectedIds = entryIds !== undefined
    ? entryIds.filter((id) => offered.some((entry) => entry.id === id))
    : library ? initiallySelected(library, offered, packs) : [];
  const chosenPacks = library?.packs.filter((pack) => packs.includes(libraryPackKey(pack))) ?? [];
  const hasUnchosenFrameworks = library !== undefined && library.packs.some((pack) => !packs.includes(libraryPackKey(pack)));
  const toActivate = chosenPacks.filter((pack) => !pack.active);
  const adoptedCount = library?.entries.filter((entry) => entry.status === "adopted").length ?? 0;
  const packNames = [...new Set(chosenPacks.map((pack) => frameworkGroup(pack.framework, pack.name).name))];
  const mappingUpdates = library?.mappingUpdates ?? [];
  const updateFrameworks = library
    ? [...new Set(mappingUpdates.flatMap((update) => groupCodes(library, update.requirements).map((group) => group.name)))]
    : [];

  // A step past the first needs a chosen framework, and the owner step needs at least one selected control.
  const step: StarterStep = !isSeeded || !library
    ? current
    : current !== FIRST_STEP && chosenPacks.length === 0
      ? FIRST_STEP
      : current === "owner" && selectedIds.length === 0
        ? "controls"
        : current;
  const stepIndex = STARTER_STEPS.indexOf(step);
  const coverageRead = useQuery({ ...packsQuery(access), enabled: effectiveOpen && step === "review" });

  // Once seeded, store any fallback to an earlier step so checking a framework or control never jumps ahead.
  useEffect(() => {
    if (isOpen && isSeeded && step !== current) setCurrent(step);
  }, [isOpen, isSeeded, step, current]);

  // Moving to another step moves focus to its heading, so the step is announced. Opening on a step does not.
  useEffect(() => {
    if (!isOpen || announcedStep.current === step) return;
    announcedStep.current = step;
    const frame = window.requestAnimationFrame(() => stepHeading.current?.focus());
    return () => window.cancelAnimationFrame(frame);
  }, [isOpen, step]);

  // Reset the drawer's scroll container to the top whenever switching steps or opening Review mappings.
  useEffect(() => {
    if (!isOpen) return;
    const frame = window.requestAnimationFrame(() => {
      const openDialog = document.querySelector<HTMLDialogElement>('dialog[aria-modal="true"][open]');
      if (!openDialog) return;
      for (const candidate of openDialog.querySelectorAll<HTMLElement>("*")) {
        if (candidate.scrollTop > 0) setElementScrollTop(candidate, 0);
      }
    });
    return () => window.cancelAnimationFrame(frame);
  }, [isOpen, mode, step, reviewingMappings]);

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
      toast.done(t("createdFromStarterSet", { value: controlCount(created.count) }), { href: workspaceHref("controls") });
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
      // The list may not be read yet here: the shell and the tests read only which packs are active.
      void queryClient.invalidateQueries({ queryKey: packKeys.activation(access) });
      await queryClient.invalidateQueries({ queryKey: starterKeys.library(access), exact: true });
      void queryClient.invalidateQueries({ queryKey: connectorCoverageKeys.view(access), exact: true });
    },
    onError: (failure) => {
      void queryClient.invalidateQueries({ queryKey: starterKeys.library(access), exact: true });
      void queryClient.invalidateQueries({ queryKey: packKeys.list(access) });
      void queryClient.invalidateQueries({ queryKey: connectorCoverageKeys.view(access), exact: true });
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

  /** What an adoption or import changes on the server: how many requirements have a control, the library's states, and the register cache. */
  function refreshAfterCreating() {
    void queryClient.invalidateQueries({ queryKey: packKeys.list(access) });
    void queryClient.invalidateQueries({ queryKey: starterKeys.library(access), exact: true });
    invalidateControlData(queryClient, access);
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
        setError(t("couldNotCreateTheControlsNothingWasCreated"));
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
      toast.done(t("mappingsAddedTo1Controls", { count: added, value: formatCount(added) }));
      refreshAfterCreating();
      if (openOn === "mappings") {
        close({ viewedControls: true, added: true });
      } else {
        setReviewingMappings(false);
      }
    },
    onError: (failure) => {
      if (!(failure instanceof MappingsPartlyAdded)) return;
      if (rejectScope(failure.reason)) return;
      setError(failure.added === 0
        ? t("couldNotAddTheMappingsNoControlWas")
        : t("mappingsWereAddedTo1Of2Controls", { value: failure.added, second: failure.total }));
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
      toast.done(t("recordControlsImported", { value: result.adoption.created.length }), { href: workspaceHref("controls") });
      refreshAfterCreating();
      close({ viewedControls: true, added: true });
    },
    onError: (failure) => {
      if (rejectScope(failure)) return;
      setError(failure instanceof ApiError && failure.status === 413
        ? t("theFileIsLargerThanThisServerAccepts")
        : t("couldNotImportTheListNothingWasCreated"));
    },
  });

  const busy = activate.isPending || create.isPending || addMappings.isPending || runImport.isPending;

  const noOwner = owner ? null : ["owner", t("chooseAnOwner")] as const;
  const noControl = selectedIds.length === 0 && offered.length > 0 ? ["controls", t("selectAtLeastOneControl")] as const : null;
  const { showMissing, missingStatus } = useMissingInput<"file" | "owner" | "mappings" | "frameworks" | "controls">(
    mode === "import" ? (file ? noOwner : ["file", t("chooseAFileToImport")])
      : reviewingMappings ? (updateIds.length === 0 ? ["mappings", t("selectAtLeastOneControl")] : null)
        : step === "frameworks" ? (packs.length === 0 ? ["frameworks", t("chooseAtLeastOneFramework")] : null)
          : step === "controls" ? noControl
            : step === "owner" ? noOwner : null,
    `${isOpen}:${reviewingMappings}:${step}`,
  );

  const ownerPicker = (
    <PersonPicker access={access} role="operator" {...CONTROL_OWNER} label={t("owner")} value={owner} status={missingStatus("owner")}
      labelTooltip={t("ownsEveryCreatedControl")}
      knownPeople={ownerRead.data ? [ownerRead.data] : undefined}
      onChange={(value) => { setOwner(value); changed(); }} onAuthFailure={onAccessChange} isRequired isDisabled={busy} />
  );

  const reviewPacks = (coverageRead.data ?? []).filter((pack) => (created?.packKeys ?? packs).includes(libraryPackKey(pack)));

  const starterContent = !library ? (
    libraryRead.isError ? (
      <PageFailure kind="load" title={t("couldNotLoadTheStarterSet")}
        onRetry={() => void libraryRead.refetch()} />
    ) : (
      <RegionSkeleton label={t("loadingTheStarterSet")} rows={2} />
    )
  ) : !isSeeded ? (
    <RegionSkeleton label={t("loadingTheStarterSet")} rows={2} />
  ) : reviewingMappings ? (
    <ContentStack>
      <Text as="p">
        {t("starterMappings", { frameworks: formatNameList(updateFrameworks) })}
      </Text>
      <InlineRow>
        <Text role="status" hasTabularNumbers>{t("selectedCount", { selected: formatCount(updateIds.length), total: formatCount(mappingUpdates.length) })}</Text>
        <Button label={t("selectAll")} variant="ghost"
          isDisabled={busy || mappingUpdates.length === 0 || updateIds.length === mappingUpdates.length}
          tooltip={!busy && mappingUpdates.length > 0 && updateIds.length === mappingUpdates.length
            ? t("everyControlIsAlreadySelected")
            : undefined}
          onClick={() => setUpdateIds(mappingUpdates.map((update) => update.controlId))} />
        <Button label={t("clear")} variant="ghost" isDisabled={busy || updateIds.length === 0}
          tooltip={!busy && updateIds.length === 0 ? t("noControlsAreSelected") : undefined}
          onClick={() => setUpdateIds([])} />
      </InlineRow>
      <MissingNote status={missingStatus("mappings")} />
      <CheckboxList label={t("controlsAlreadyInThisWorkspace")} isLabelHidden value={updateIds} isDisabled={busy}
        onChange={setUpdateIds}>
        {mappingUpdates.map((update: MappingUpdate) => (
          <CheckboxListItem key={update.controlId} value={update.controlId} label={update.title}
            description={<TightStack><CodeGroups groups={groupCodes(library, update.requirements)} /></TightStack>} />
        ))}
      </CheckboxList>
    </ContentStack>
  ) : (
    <FormSection title={stepLabels[step]} headingRef={stepHeading}>
      <FormDrawerHeaderContent>
        <Stepper activeStep={stepIndex} label={t("addStarterControls")} orientation="horizontal"
          onStepClick={(index) => { if (index < stepIndex && step !== "review") goTo(STARTER_STEPS[index]!); }}>
          {STARTER_STEPS.map((name, index) => (
            <Step key={name} step={index} label={stepLabels[name]} isDisabled={index > stepIndex} />
          ))}
        </Stepper>
      </FormDrawerHeaderContent>
      {step === "frameworks" && mappingUpdates.length > 0 && (
        <RowWithAction
          summary={(
            <Text color="secondary">
              {t("availableMappings", { value: t("existingControls", { count: mappingUpdates.length, value: formatCount(mappingUpdates.length) }), second: formatNameList(updateFrameworks) })}
            </Text>
          )}
          action={(
            <Button label={t("reviewMappings")} variant="secondary" isDisabled={busy}
              onClick={() => { setReviewingMappings(true); setError(""); }} />
          )}
        />
      )}
      {step === "frameworks" && (
        <CheckboxList label={t("frameworks")} status={missingStatus("frameworks")} isLabelHidden value={packs} isDisabled={busy}
          description={t("controlsAreMappedToTheRequirementsOfThe")}
          onChange={(value) => { setPacks(value); setEntryIds(undefined); changed(); }}>
          {library.packs.map((pack) => (
            <CheckboxListItem key={libraryPackKey(pack)} value={libraryPackKey(pack)} label={<Mark kind="framework" id={pack.framework} inline>{packListName({ ...pack, origin: "shipped" })}</Mark>}
              description={pack.active ? t("active") : t("notActiveYet")} />
          ))}
        </CheckboxList>
      )}
      {step === "controls" && (
        <ContentStack>
          {offered.length === 0 ? (
            entryId === undefined ? (
              <EmptyState
                variant="first-use"
                hint={hasUnchosenFrameworks
                  ? t("chooseAnotherFrameworkToAddMoreControlsOr")
                  : t("allStarterControlsForTheseFrameworksAreAlready")}
              >
                {t("nothingLeftToAdd")}
              </EmptyState>
            ) : (
              <EmptyState
                variant="first-use"
                hint={t("thisStarterControlWasAddedSinceThePage")}
              >
                {t("noLongerOffered")}
              </EmptyState>
            )
          ) : (
            <>
              <InlineRow>
                <Text role="status" hasTabularNumbers>{t("selectedCount", { selected: formatCount(selectedIds.length), total: formatCount(offered.length) })}</Text>
                <Button label={t("selectAll")} variant="ghost"
                  isDisabled={busy || offered.length === 0 || selectedIds.length === offered.length}
                  tooltip={!busy && offered.length > 0 && selectedIds.length === offered.length
                    ? t("everyOfferedControlIsAlreadySelected")
                    : undefined}
                  onClick={() => { setEntryIds(offered.map((entry) => entry.id)); changed(); }} />
                <Button label={t("clear")} variant="ghost" isDisabled={busy || selectedIds.length === 0}
                  tooltip={!busy && selectedIds.length === 0 ? t("noControlsAreSelected") : undefined}
                  onClick={() => { setEntryIds([]); changed(); }} />
              </InlineRow>
              <MissingNote status={missingStatus("controls")} />
              {entryId === undefined && adoptedCount > 0 && (
                <Text color="secondary">
                  {t("alreadyAdopted", { count: adoptedCount, value: formatCount(adoptedCount) })}
                </Text>
              )}
              <CheckboxList label={t("starterControls")} isLabelHidden value={selectedIds} isDisabled={busy}
                onChange={(value) => { setEntryIds(value); changed(); }}>
                {offered.map((entry) => (
                  <CheckboxListItem key={entry.id} value={entry.id} align="first-line" label={<Text>{entry.title}</Text>}
                    description={(
                      <TightStack>
                        <Text color="secondary">{entry.objective}</Text>
                        <InlineFacts
                          items={[
                            intervalText[entry.reviewInterval],
                            evidenceTypeLabel(entry.evidence.evidenceCadence),
                            entry.status === "not_adopted" ? t("notAdoptedBefore") : undefined,
                            library && coveredByOwnControl(library, entry, packs) ? t("coveredByOwnControl") : undefined,
                          ]}
                        />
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
            {t("starterCreates", { controls: controlCount(selectedIds.length), frameworks: formatNameList(packNames) })}
            {offered.length > selectedIds.length && t("unselectedControls", { count: offered.length - selectedIds.length, value: formatCount(offered.length - selectedIds.length) })}
          </Text>
        </ContentStack>
      )}
      {step === "review" && (
        <StarterReview created={created} owner={ownerRead.data} packs={reviewPacks} onLeave={leave}
          isLoading={coverageRead.isFetching} hasFailed={coverageRead.isError} onRetry={() => void coverageRead.refetch()} />
      )}
    </FormSection>
  );

  const ready = mode === "import" || (library !== undefined && isSeeded);
  const reviewing = mode === "starter" && !reviewingMappings && step === "review";
  const emptyControls = mode === "starter" && !reviewingMappings && step === "controls" && ready && offered.length === 0;
  const emptyCanChooseMore = emptyControls && entryId === undefined && hasUnchosenFrameworks;
  const emptyCloseOnly = emptyControls && !emptyCanChooseMore;

  const choseOtherFrameworks = packs.length !== initialPacks.length || packs.some((key) => !initialPacks.includes(key));
  const choseOtherControls = entryIds !== undefined
    && (initialEntryIds === undefined || entryIds.length !== initialEntryIds.length || entryIds.some((id) => !initialEntryIds.includes(id)));
  /** Anything chosen since the flow opened; closing then asks before discarding it. The review has nothing left to discard. */
  const isDirty = created === undefined && (mode === "import"
    ? file !== null || owner !== access.memberId
    : choseOtherFrameworks || choseOtherControls || owner !== access.memberId);

  const action: { label: string; run: () => void } | undefined = mode === "import"
    ? { label: t("importControls"), run: () => runImport.mutate() }
    : reviewingMappings ? { label: t("addMappings"), run: () => addMappings.mutate() }
      : step === "frameworks" ? { label: t("continue"), run: () => (toActivate.length > 0 ? setConfirming(toActivate.map((pack) => packListName({ ...pack, origin: "shipped" }))) : goTo("controls")) }
        : step === "controls"
          ? (emptyCanChooseMore ? { label: t("chooseFrameworks"), run: () => goTo("frameworks") }
            : emptyCloseOnly ? undefined
              : { label: t("continue"), run: () => goTo("owner") })
          : step === "owner" ? { label: selectedIds.length === 0 ? t("createControls") : t("create1", { value: controlCount(selectedIds.length) }), run: () => create.mutate() }
            : { label: t("openControls"), run: openControls };
  const backTo: StarterStep | undefined = step === "controls" ? "frameworks" : step === "owner" ? "controls" : undefined;
  const drawerTitle = mode === "import"
    ? t("importControls")
    : openOn === "mappings" && reviewingMappings
      ? t("reviewMappings")
      : t("addStarterControls");
  const subtitle = mode === "starter" && reviewingMappings
    ? t("addNewFrameworkMappingsToAdoptedControls")
    : undefined;
  const stepKey = mode === "import" ? "import" : reviewingMappings ? "mappings" : step;
  return (
    <>
      <FormDrawer isOpen={isOpen} title={drawerTitle} size="wide"
        subtitle={subtitle}
        stepKey={stepKey}
        cancelLabel={reviewing || emptyControls ? t("close") : t("cancel")}
        isDirty={isDirty} onClose={() => close()} onSubmit={action?.run} submitLabel={action?.label} isSubmitting={busy}
        isSubmitDisabled={!ready} onMissing={showMissing} error={error || undefined}
        onBack={mode === "starter" && (reviewingMappings || (backTo && !emptyControls))
          ? () => { if (reviewingMappings) setReviewingMappings(false); else if (backTo) goTo(backTo); }
          : undefined}>
        {mode === "starter" ? starterContent : (
          <ControlListImport
            format={format}
            file={file}
            fileStatus={missingStatus("file")}
            problems={problems}
            isBusy={busy}
            ownerPicker={ownerPicker}
            onFormatChange={(next) => {
              setFormat(next);
              setFile(null);
              setProblems([]);
              changed();
            }}
            onFileChange={(next) => {
              setFile(next);
              setProblems([]);
              changed();
            }}
          />
        )}
      </FormDrawer>
      <OverlayPresence value={confirming ?? null}>
        {(activeNames) => (
          <ActivateFrameworksDialog names={activeNames} isBusy={activate.isPending}
            error={activate.isError && !isScopeFailure(activate.error) ? t("couldNotActivateEveryFrameworkNothingElseWas") : undefined}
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
    super(translate("mappingsWereNotAddedToEveryControl"));
  }
}
