import { connectorText } from "../connectors/connectorText";
import { useTranslation } from "react-i18next";
import { formatNumber } from "../i18n";
import { Button } from "@astryxdesign/core/Button";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { RadioList, RadioListItem } from "@astryxdesign/core/RadioList";
import { Selector } from "@astryxdesign/core/Selector";
import { Text } from "@astryxdesign/core/Text";
import { TextArea } from "@astryxdesign/core/TextArea";
import { VisuallyHidden } from "@astryxdesign/core/VisuallyHidden";
import { useCallback, useEffect, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { ScopeEntryFields } from "../program-scope/ScopeEntryForm";
import { personInSentence, ScopePageActions } from "../program-scope/ScopeRecords";
import {
  createScopeEntry,
  listScopeEntries,
  normalizeScopeDefinition,
  scopeKinds,
  type ScopeEntry,
} from "../program-scope/transport";
import { useScopeRecords } from "../program-scope/useScopeRecords";
import { ApiError, isAuthError } from "../shared/apiError";
import { codePointLength, trimProgramText } from "../shared/decoders";
import { SHORT_REASON_MAX } from "../shared/limits";
import { createRequestId } from "../shared/requestId";
import { withRequestTimeout } from "../shared/timeouts";
import { DateText } from "../ui/DateText";
import { EmptyState, Facts, TightStack } from "../ui/layout";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import type {
  DecisionFailure,
  NotCovered,
  Repository,
  RepositoryDecision,
  RepositoryDecisionInput,
} from "./repositories";
import type { Decided } from "./useRepositories";
import { collectionFailureMessage } from "./verification";

const titleText = () => connectorText("providers.common.decideRepository");

const guidance: Record<NotCovered["change"], string | null> = {
  undecided: null,
  get no_scope_entry() { return connectorText("providers.github.itWasSelectedWhenThisServerUpgradedAnd"); },
  get scope_entry_retired() { return connectorText("providers.github.itsProgramScopeEntryIsNoLongerIn"); },
  get no_longer_accessible() { return connectorText("providers.github.githubNoLongerListsThisRepositorySoIt2"); },
  get renamed() { return connectorText("providers.github.itWasSelectedUnderAnotherNameSelectIt"); },
  get transferred() { return connectorText("providers.github.itWasSelectedUnderAnotherAccountSelectIt"); },
  get archived() { return connectorText("providers.github.itIsArchivedOnGitHubSelectItAgain"); },
};

const submitLabels: Record<RepositoryDecision | "none", string> = {
  get selected() { return connectorText("providers.common.selectRepository"); },
  get out_of_scope() { return connectorText("providers.common.markOutOfScope"); },
  get none() { return connectorText("providers.common.saveDecision"); },
};

/** A repository GitHub no longer lists can only be marked out of scope, whatever it was before. */
function initialDecision(repository: Repository): RepositoryDecision | "" {
  if (!repository.accessible) return "out_of_scope";
  return repository.decision ?? "";
}

/** Recorded decision audit, last collection window and checkpoint for this repository. */
function RepositoryDetails({ repository }: { repository: Repository }) {
  const { t: tProvider } = useTranslation("evidence-connectors");
  const { decidedBy, decidedAt, decidedAtUpgrade, lastWindow, checkpoint } = repository;
  if (!decidedBy && !decidedAtUpgrade && !lastWindow && !checkpoint) return null;
  return (
    <Facts placement="peek">
      {(decidedBy || decidedAtUpgrade) && (
        <MetadataListItem label={tProvider("providers.github.currentDecision")}>
          {decidedBy ? (
            <>{tProvider("providers.github.by")} <bdi>{personInSentence(decidedBy)}</bdi>{decidedAt && <>, <DateText value={decidedAt} /></>}</>
          ) : tProvider("providers.github.selectedWhenThisServerUpgraded")}
        </MetadataListItem>
      )}
      {lastWindow && (
        <MetadataListItem label={tProvider("providers.github.lastWindow")}>
          <TightStack>
            <Text>
              <DateText value={lastWindow.from} withTime /> {tProvider("providers.github.toDate")} <DateText value={lastWindow.until} withTime />
            </Text>
            <Text type="supporting">{tProvider("providers.common.recorded")} <DateText value={lastWindow.recordedAt} withTime /></Text>
            {!lastWindow.complete && <Text type="supporting">{collectionFailureMessage(lastWindow.reason ?? "")}</Text>}
          </TightStack>
        </MetadataListItem>
      )}
      {checkpoint && (
        <MetadataListItem label={tProvider("providers.github.checkpoint")}>
          <DateText value={checkpoint} withTime />
        </MetadataListItem>
      )}
    </Facts>
  );
}

/** Selects a repository under a Program scope entry, or marks it out of scope with a reason. */
export default function RepositoryDecisionDrawer({ repository, change, access, onAccessError, onDecide, onDecided, onClose }: {
  repository: Repository;
  change?: NotCovered;
  access: WorkspaceAccess;
  onAccessError: (failure: unknown) => void;
  onDecide: (decision: RepositoryDecisionInput) => Promise<Decided>;
  onDecided: (decision: RepositoryDecision) => void;
  onClose: () => void;
}) {
  const { t: tProvider } = useTranslation("evidence-connectors");
  const initial = initialDecision(repository);
  const [decision, setDecision] = useState<RepositoryDecision | "">(initial);
  const [entryId, setEntryId] = useState(repository.scopeEntry?.id ?? "");
  const [reason, setReason] = useState(repository.reason ?? "");
  const [submitted, setSubmitted] = useState(false);
  const [busy, setBusy] = useState(false);
  const [failure, setFailure] = useState<DecisionFailure>();
  const [creatingScope, setCreatingScope] = useState(false);
  const [scopeKind, setScopeKind] = useState<string | undefined>(undefined);
  const [scopeName, setScopeName] = useState("");
  const [scopeDescription, setScopeDescription] = useState("");
  const [scopeSubmitted, setScopeSubmitted] = useState(false);
  const [savingScope, setSavingScope] = useState(false);
  const [scopeError, setScopeError] = useState("");
  const [createdEntry, setCreatedEntry] = useState<ScopeEntry | null>(null);
  const [scopeAnnouncement, setScopeAnnouncement] = useState("");
  const formRef = useRef<HTMLFormElement | null>(null);
  const addScopeButtonRef = useRef<HTMLButtonElement | null>(null);
  const pendingFocusRef = useRef<"scope-type" | "add-scope" | "scope-selector" | "decision" | null>(null);
  const scopeRequestIdRef = useRef(createRequestId());
  const scopeAbortRef = useRef<AbortController | null>(null);

  useEffect(() => () => {
    scopeAbortRef.current?.abort();
  }, []);

  const read = useCallback(
    (before: string | null, signal: AbortSignal) => listScopeEntries(access, before, signal),
    [access],
  );
  const entries = useScopeRecords(read, onAccessError);
  const listedItems = entries.page?.items ?? [];
  const items = createdEntry && !listedItems.some((entry) => entry.id === createdEntry.id)
    ? [createdEntry, ...listedItems]
    : listedItems;
  const chosen = items.find((entry) => entry.id === entryId);

  useEffect(() => {
    const target = pendingFocusRef.current;
    if (!target) return;
    pendingFocusRef.current = null;
    const frame = window.requestAnimationFrame(() => {
      const form = formRef.current;
      if (!form || !form.isConnected) return;
      const checkedRadio = 'input[type="radio"]:checked, [role="radio"][aria-checked="true"]';
      const candidate = target === "scope-type" || target === "scope-selector"
        ? form.querySelector<HTMLElement>('button[role="combobox"], [role="combobox"]')
        : target === "add-scope"
          ? (addScopeButtonRef.current ?? form.querySelector<HTMLElement>(checkedRadio))
          : form.querySelector<HTMLElement>(checkedRadio);
      (candidate ?? form.querySelector<HTMLElement>('button:not([disabled]), input:not([disabled]), [role="combobox"]'))?.focus();
    });
    return () => window.cancelAnimationFrame(frame);
  }, [creatingScope, entryId, entries.status]);
  const trimmedReason = trimProgramText(reason);
  const reasonLength = codePointLength(trimmedReason);

  const noScopeEntries = entries.status === "ready" && items.length === 0;
  const missing = decision === "" ? tProvider("providers.common.chooseADecision")
    : decision === "selected" ? (chosen ? "" : noScopeEntries ? tProvider("providers.github.addAScopeEntryFirst") : tProvider("providers.github.chooseAScopeEntry"))
    : reasonLength === 0 ? tProvider("providers.github.enterAReason")
    : reasonLength > SHORT_REASON_MAX ? tProvider("providers.common.useUpToCharacters", { v0: formatNumber(SHORT_REASON_MAX) }) : "";
  const dirty = decision !== initial
    || (decision === "selected" && entryId !== (repository.scopeEntry?.id ?? ""))
    || (decision === "out_of_scope" && trimmedReason !== trimProgramText(repository.reason ?? ""));
  const scopeInput = normalizeScopeDefinition(scopeKind, scopeName, scopeDescription);
  const scopeMissing = !scopeKind ? tProvider("providers.github.chooseAScopeType") : !scopeInput ? tProvider("providers.github.enterANameAndADescription") : "";
  const scopeDirty = scopeKind !== undefined || scopeName !== "" || scopeDescription !== "";
  const scopeEntryFailure = failure?.field === "scopeEntry" ? failure.message : undefined;
  const bannerFailure = failure && !failure.field ? failure.message : undefined;
  const guide = change ? guidance[change.change] : null;

  function changeScopeField() {
    setScopeError("");
    scopeRequestIdRef.current = createRequestId();
  }

  function openAddScope() {
    pendingFocusRef.current = "scope-type";
    setScopeAnnouncement("");
    setCreatingScope(true);
    setScopeSubmitted(false);
    setScopeError("");
  }

  function closeAddScope() {
    if (savingScope) return;
    pendingFocusRef.current = "add-scope";
    setCreatingScope(false);
    setScopeSubmitted(false);
    setScopeError("");
  }

  async function submitScope() {
    setScopeSubmitted(true);
    if (savingScope || !scopeInput) return;
    scopeAbortRef.current?.abort();
    const controller = new AbortController();
    scopeAbortRef.current = controller;
    setSavingScope(true);
    setScopeError("");
    try {
      const created = await createScopeEntry(
        access,
        scopeInput,
        scopeRequestIdRef.current,
        withRequestTimeout(controller.signal),
      );
      if (controller.signal.aborted) return;
      setCreatedEntry(created);
      entries.remember(created);
      setEntryId(created.id);
      setFailure(undefined);
      setSubmitted(false);
      pendingFocusRef.current = "scope-selector";
      setScopeAnnouncement(tProvider("providers.github.scopeEntrySavedAndSelected", { v0: created.name }));
      setCreatingScope(false);
      setScopeKind(undefined);
      setScopeName("");
      setScopeDescription("");
      setScopeSubmitted(false);
      setScopeError("");
      scopeRequestIdRef.current = createRequestId();
    } catch (error) {
      if (controller.signal.aborted) return;
      if (entries.rejectScope(error)) {
        setCreatedEntry(null);
        if (!isAuthError(error)) {
          pendingFocusRef.current = "decision";
          setCreatingScope(false);
          setScopeKind(undefined);
          setScopeName("");
          setScopeDescription("");
          setScopeSubmitted(false);
          setScopeError("");
        }
        return;
      }
      const conflictCode = error instanceof ApiError && error.status === 409 ? error.code : undefined;
      if (conflictCode) scopeRequestIdRef.current = createRequestId();
      setScopeError(
        conflictCode === "request_id_reused"
          ? tProvider("providers.github.thisRequestConflictsWithAnEarlierOneTry")
          : tProvider("providers.github.couldNotSaveTheScopeEntryTryAgain"),
      );
    } finally {
      if (!controller.signal.aborted) setSavingScope(false);
    }
  }

  async function submit() {
    setSubmitted(true);
    if (busy || missing || decision === "") return;
    setBusy(true);
    setFailure(undefined);
    const outcome = await onDecide(
      decision === "selected"
        ? { repositoryId: repository.repositoryId, decision, scopeEntryId: entryId }
        : { repositoryId: repository.repositoryId, decision, reason: trimmedReason },
    );
    setBusy(false);
    if (outcome.ok) onDecided(decision);
    else setFailure(outcome.failure);
  }

  return (
    <FormDrawer
      title={creatingScope ? tProvider("providers.github.addScopeEntry") : titleText()}
      size="wide"
      stepKey={creatingScope ? "scope" : "decision"}
      formRef={formRef}
      onClose={onClose}
      onSubmit={() => void (creatingScope ? submitScope() : submit())}
      subtitle={creatingScope
        ? tProvider("providers.github.startsInScopeTodayAndReturnsTo", { v0: repository.fullName })
        : tProvider("providers.github.savesYourDecisionForItIsRecordedIn", { v0: repository.fullName })}
      submitLabel={creatingScope ? tProvider("providers.github.saveScopeEntry") : submitLabels[decision || "none"]}
      isSubmitting={creatingScope ? savingScope : busy}
      isDirty={dirty || scopeDirty}
      disabledReason={(creatingScope ? scopeMissing : missing) || undefined}
      error={(creatingScope ? scopeError : bannerFailure) || undefined}
      onBack={creatingScope ? closeAddScope : undefined}
    >
      <VisuallyHidden as="div" role="status" aria-live="polite" aria-atomic="true">
        {scopeAnnouncement}
      </VisuallyHidden>
      {creatingScope ? (
        <ScopeEntryFields
          kind={scopeKind}
          name={scopeName}
          description={scopeDescription}
          busy={savingScope}
          submitted={scopeSubmitted}
          inputValid={scopeInput !== undefined}
          onKindChange={(value) => { setScopeKind(value); changeScopeField(); }}
          onNameChange={(value) => { setScopeName(value); changeScopeField(); }}
          onDescriptionChange={(value) => { setScopeDescription(value); changeScopeField(); }}
        />
      ) : (
        <>
          {guide && <Text as="p" color="secondary">{guide}</Text>}
          <RepositoryDetails repository={repository} />
          <RadioList label={tProvider("providers.common.decision")} value={decision} isDisabled={busy}
            onChange={(value) => { setDecision(value as RepositoryDecision); setFailure(undefined); }}>
            <RadioListItem value="selected" label={tProvider("providers.common.selectThisRepository")} isDisabled={!repository.accessible}
              description={repository.accessible
                ? tProvider("providers.github.collectItAsPartOfAProgramScope")
                : tProvider("providers.github.githubNoLongerListsItSoItCannot")} />
            <RadioListItem value="out_of_scope" label={tProvider("providers.common.markOutOfScope")}
              description={tProvider("providers.github.doNotCollectItAndRecordWhy")} />
          </RadioList>
          {decision === "selected" && (
            <>
              {items.length > 0 && (
                <Selector label={tProvider("providers.github.programScopeEntry")} value={chosen?.id} isRequired isDisabled={busy}
                  description={tProvider("providers.github.entriesThatAreInScopeToday")}
                  options={items.map((entry) => ({
                    value: entry.id, label: entry.name, description: scopeKinds[entry.kind],
                  }))}
                  onChange={(value) => { setEntryId(value); setFailure(undefined); }}
                  status={scopeEntryFailure
                    ? { type: "error", message: scopeEntryFailure }
                    : submitted && !chosen ? { type: "error", message: tProvider("providers.github.chooseAScopeEntry") } : undefined} />
              )}
              {noScopeEntries && (
                <EmptyState
                  variant="first-use"
                  placement="region"
                  hint={tProvider("providers.github.addOneHereToSelectThisRepository")}
                  action={(
                    <Button
                      ref={addScopeButtonRef}
                      label={tProvider("providers.github.addScopeEntry")}
                      variant="secondary"
                      isDisabled={busy}
                      onClick={openAddScope}
                    />
                  )}
                >
                  {tProvider("providers.github.noScopeEntriesYet")}
                </EmptyState>
              )}
              {entries.status === "unavailable" && !createdEntry && (
                <Text as="p" color="secondary">{tProvider("providers.github.programScopeEntriesCouldNotBeRead")}</Text>
              )}
              <ScopePageActions label={tProvider("providers.github.scopeEntries")} status={entries.status}
                hasOlder={(entries.page?.nextBefore ?? null) !== null} disabled={busy}
                load={() => void entries.load(entries.page?.nextBefore ?? null)} />
            </>
          )}
          {decision === "out_of_scope" && (
            <TextArea label={tProvider("providers.common.reason")} value={reason} onChange={setReason} isRequired isDisabled={busy}
              description={tProvider("providers.common.upToCharacters", { v0: formatNumber(SHORT_REASON_MAX) })}
              status={submitted && missing ? { type: "error", message: missing } : undefined} />
          )}
        </>
      )}
    </FormDrawer>
  );
}
