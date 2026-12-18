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
import { FormSection } from "../ui/forms/FormSection";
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

/** What a repository is in the program's scope: a system. */
const REPOSITORY_SCOPE_KIND = "system";

/** The name a new scope entry for a repository starts with: the repository's own name, without its owner. */
function repositoryScopeName(repository: Pick<Repository, "fullName">): string {
  return repository.fullName.split("/").pop() || repository.fullName;
}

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
/** Whether `RepositoryDetails` has a fact to show: without one its section is left out. */
function hasRepositoryDetails({ decidedBy, decidedAtUpgrade, lastWindow, checkpoint }: Repository): boolean {
  return Boolean(decidedBy || decidedAtUpgrade || lastWindow || checkpoint);
}

function RepositoryDetails({ repository }: { repository: Repository }) {
  const { t } = useTranslation("evidence-connectors");
  const { decidedBy, decidedAt, decidedAtUpgrade, lastWindow, checkpoint } = repository;
  if (!hasRepositoryDetails(repository)) return null;
  return (
    <Facts placement="peek">
      {(decidedBy || decidedAtUpgrade) && (
        <MetadataListItem label={t("providers.github.currentDecision")}>
          {decidedBy ? (
            <>{t("providers.github.by")} <bdi>{personInSentence(decidedBy)}</bdi>{decidedAt && <>, <DateText value={decidedAt} /></>}</>
          ) : t("providers.github.selectedWhenThisServerUpgraded")}
        </MetadataListItem>
      )}
      {lastWindow && (
        <MetadataListItem label={t("providers.github.lastWindow")}>
          <TightStack>
            <Text>
              <DateText value={lastWindow.from} withTime /> {t("providers.github.toDate")} <DateText value={lastWindow.until} withTime />
            </Text>
            <Text type="supporting">{t("providers.common.recorded")} <DateText value={lastWindow.recordedAt} withTime /></Text>
            {!lastWindow.complete && <Text type="supporting">{collectionFailureMessage(lastWindow.reason ?? "")}</Text>}
          </TightStack>
        </MetadataListItem>
      )}
      {checkpoint && (
        <MetadataListItem label={t("providers.github.checkpoint")}>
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
  const { t } = useTranslation("evidence-connectors");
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
  const pendingFocusRef = useRef<"scope-type" | "scope-description" | "add-scope" | "scope-selector" | "decision" | null>(null);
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
      const candidate = target === "scope-description"
        ? form.querySelector<HTMLElement>("textarea:not([disabled])")
        : target === "scope-type" || target === "scope-selector"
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
  const missing = decision === "" ? t("providers.common.chooseADecision")
    : decision === "selected" ? (chosen ? "" : noScopeEntries ? t("providers.github.addAScopeEntryFirst") : t("providers.github.chooseAScopeEntry"))
    : reasonLength === 0 ? t("providers.github.enterAReason")
    : reasonLength > SHORT_REASON_MAX ? t("providers.common.useUpToCharacters", { v0: formatNumber(SHORT_REASON_MAX) }) : "";
  const dirty = decision !== initial
    || (decision === "selected" && entryId !== (repository.scopeEntry?.id ?? ""))
    || (decision === "out_of_scope" && trimmedReason !== trimProgramText(repository.reason ?? ""));
  const scopeInput = normalizeScopeDefinition(scopeKind, scopeName, scopeDescription);
  const scopeMissing = !scopeKind ? t("providers.github.chooseAScopeType") : !scopeInput ? t("providers.github.enterANameAndADescription") : "";
  // The form opens on what a repository is (a system) and its name, so only a change from those asks before discarding.
  const scopeDirty = (scopeKind !== undefined && scopeKind !== REPOSITORY_SCOPE_KIND)
    || (scopeName !== "" && scopeName !== repositoryScopeName(repository)) || scopeDescription !== "";
  const scopeEntryFailure = failure?.field === "scopeEntry" ? failure.message : undefined;
  const bannerFailure = failure && !failure.field ? failure.message : undefined;
  const guide = change ? guidance[change.change] : null;

  function changeScopeField() {
    setScopeError("");
    scopeRequestIdRef.current = createRequestId();
  }

  function openAddScope() {
    // A repository is a system: the type is chosen for the reader and the name starts as the repository's own, so the
    // description is the one field left to write (both stay editable).
    if (scopeKind === undefined) setScopeKind(REPOSITORY_SCOPE_KIND);
    if (scopeName === "") setScopeName(repositoryScopeName(repository));
    pendingFocusRef.current = "scope-description";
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
      setScopeAnnouncement(t("providers.github.scopeEntrySavedAndSelected", { v0: created.name }));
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
          ? t("providers.github.thisRequestConflictsWithAnEarlierOneTry")
          : t("providers.github.couldNotSaveTheScopeEntryTryAgain"),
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
      title={creatingScope ? t("providers.github.addScopeEntry") : titleText()}
      size="wide"
      stepKey={creatingScope ? "scope" : "decision"}
      formRef={formRef}
      onClose={onClose}
      onSubmit={() => void (creatingScope ? submitScope() : submit())}
      subtitle={repository.fullName}
      submitLabel={creatingScope ? t("providers.github.saveScopeEntry") : submitLabels[decision || "none"]}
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
        <FormSection title={t("providers.common.scope")} description={t("providers.github.startsInScopeTodayAndReturnsTo", { v0: repository.fullName })}>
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
        </FormSection>
      ) : (
        <>
          {(guide || hasRepositoryDetails(repository)) && (
            <FormSection title={t("providers.common.repository")}>
              {guide && <Text as="p" color="secondary">{guide}</Text>}
              <RepositoryDetails repository={repository} />
            </FormSection>
          )}
          <FormSection title={t("providers.common.decision")}>
          <RadioList label={t("providers.common.decision")} value={decision} isDisabled={busy}
            onChange={(value) => { setDecision(value as RepositoryDecision); setFailure(undefined); }}>
            <RadioListItem value="selected" label={t("providers.common.selectThisRepository")} isDisabled={!repository.accessible}
              description={repository.accessible
                ? t("providers.github.collectItAsPartOfAProgramScope")
                : t("providers.github.githubNoLongerListsItSoItCannot")} />
            <RadioListItem value="out_of_scope" label={t("providers.common.markOutOfScope")}
              description={t("providers.github.doNotCollectItAndRecordWhy")} />
          </RadioList>
          {decision === "selected" && (
            <>
              {items.length > 0 && (
                <Selector label={t("providers.github.programScopeEntry")} value={chosen?.id} isRequired isDisabled={busy}
                  labelTooltip={t("providers.github.entriesThatAreInScopeToday")}
                  options={items.map((entry) => ({
                    value: entry.id, label: entry.name, description: scopeKinds[entry.kind],
                  }))}
                  onChange={(value) => { setEntryId(value); setFailure(undefined); }}
                  status={scopeEntryFailure
                    ? { type: "error", message: scopeEntryFailure }
                    : submitted && !chosen ? { type: "error", message: t("providers.github.chooseAScopeEntry") } : undefined} />
              )}
              {noScopeEntries && (
                <EmptyState
                  variant="first-use"
                  placement="region"
                  hint={t("providers.github.addOneHereToSelectThisRepository")}
                  action={(
                    <Button
                      ref={addScopeButtonRef}
                      label={t("providers.github.addScopeEntry")}
                      variant="secondary"
                      isDisabled={busy}
                      onClick={openAddScope}
                    />
                  )}
                >
                  {t("providers.github.noScopeEntriesYet")}
                </EmptyState>
              )}
              {entries.status === "unavailable" && !createdEntry && (
                <Text as="p" color="secondary">{t("providers.github.programScopeEntriesCouldNotBeRead")}</Text>
              )}
              <ScopePageActions label={t("providers.github.scopeEntries")} status={entries.status}
                hasOlder={(entries.page?.nextBefore ?? null) !== null} disabled={busy}
                load={() => void entries.load(entries.page?.nextBefore ?? null)} />
            </>
          )}
          {decision === "out_of_scope" && (
            <TextArea label={t("providers.common.reason")} value={reason} onChange={setReason} isRequired isDisabled={busy}
              labelTooltip={t("providers.common.upToCharacters", { v0: formatNumber(SHORT_REASON_MAX) })}
              status={submitted && missing ? { type: "error", message: missing } : undefined} />
          )}
          </FormSection>
        </>
      )}
    </FormDrawer>
  );
}
