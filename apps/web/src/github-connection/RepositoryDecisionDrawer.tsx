import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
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
import { Facts, TightStack } from "../ui/layout";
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

const TITLE = "Decide repository";

const guidance: Record<NotCovered["change"], string | null> = {
  undecided: null,
  no_scope_entry: "It was selected when this server upgraded and still needs a Program scope entry.",
  scope_entry_retired: "Its Program scope entry is no longer in scope. Map it to an entry in scope, or mark it out of scope.",
  no_longer_accessible: "GitHub no longer lists this repository, so it can only be marked out of scope until it is listed again.",
  renamed: "It was selected under another name. Select it again to confirm the current name.",
  transferred: "It was selected under another account. Select it again to confirm the current owner.",
  archived: "It is archived on GitHub. Select it again to keep collecting, or mark it out of scope.",
};

const submitLabels: Record<RepositoryDecision | "none", string> = {
  selected: "Select repository",
  out_of_scope: "Mark out of scope",
  none: "Save decision",
};

/** A repository GitHub no longer lists can only be marked out of scope, whatever it was before. */
function initialDecision(repository: Repository): RepositoryDecision | "" {
  if (!repository.accessible) return "out_of_scope";
  return repository.decision ?? "";
}

/** Recorded decision audit, last collection window and checkpoint for this repository. */
function RepositoryDetails({ repository }: { repository: Repository }) {
  const { decidedBy, decidedAt, decidedAtUpgrade, lastWindow, checkpoint } = repository;
  if (!decidedBy && !decidedAtUpgrade && !lastWindow && !checkpoint) return null;
  return (
    <Facts placement="peek">
      {(decidedBy || decidedAtUpgrade) && (
        <MetadataListItem label="Current decision">
          {decidedBy ? (
            <>By <bdi>{personInSentence(decidedBy)}</bdi>{decidedAt && <>, <DateText value={decidedAt} /></>}</>
          ) : "Selected when this server upgraded"}
        </MetadataListItem>
      )}
      {lastWindow && (
        <MetadataListItem label="Last window">
          <TightStack>
            <Text>
              <DateText value={lastWindow.from} withTime /> to <DateText value={lastWindow.until} withTime />
            </Text>
            <Text type="supporting">Recorded <DateText value={lastWindow.recordedAt} withTime /></Text>
            {!lastWindow.complete && <Text type="supporting">{collectionFailureMessage(lastWindow.reason ?? "")}</Text>}
          </TightStack>
        </MetadataListItem>
      )}
      {checkpoint && (
        <MetadataListItem label="Checkpoint">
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
  const missing = decision === "" ? "Choose a decision."
    : decision === "selected" ? (chosen ? "" : noScopeEntries ? "Add a scope entry first." : "Choose a scope entry.")
    : reasonLength === 0 ? "Enter a reason."
    : reasonLength > SHORT_REASON_MAX ? `Use up to ${SHORT_REASON_MAX.toLocaleString("en-US")} characters.` : "";
  const dirty = decision !== initial
    || (decision === "selected" && entryId !== (repository.scopeEntry?.id ?? ""))
    || (decision === "out_of_scope" && trimmedReason !== trimProgramText(repository.reason ?? ""));
  const scopeInput = normalizeScopeDefinition(scopeKind, scopeName, scopeDescription);
  const scopeMissing = !scopeKind ? "Choose a scope type." : !scopeInput ? "Enter a name and a description." : "";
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
      setScopeAnnouncement(`Scope entry ${created.name} saved and selected.`);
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
          ? "This request conflicts with an earlier one. Try again."
          : "Could not save the scope entry. Try again.",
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
      title={creatingScope ? "Add scope entry" : TITLE}
      size="wide"
      stepKey={creatingScope ? "scope" : "decision"}
      formRef={formRef}
      onClose={onClose}
      onSubmit={() => void (creatingScope ? submitScope() : submit())}
      subtitle={creatingScope
        ? `Starts in scope today and returns to ${repository.fullName}.`
        : `Saves your decision for ${repository.fullName}. It is recorded in Activity log.`}
      submitLabel={creatingScope ? "Save scope entry" : submitLabels[decision || "none"]}
      isSubmitting={creatingScope ? savingScope : busy}
      isDirty={dirty || scopeDirty}
      disabledReason={(creatingScope ? scopeMissing : missing) || undefined}
      error={(creatingScope ? scopeError : bannerFailure) || undefined}
      secondaryActions={creatingScope ? (
        <Button label="Back" variant="ghost" isDisabled={savingScope} onClick={closeAddScope} />
      ) : undefined}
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
          <RadioList label="Decision" value={decision} isDisabled={busy}
            onChange={(value) => { setDecision(value as RepositoryDecision); setFailure(undefined); }}>
            <RadioListItem value="selected" label="Select this repository" isDisabled={!repository.accessible}
              description={repository.accessible
                ? "Collect it as part of a Program scope entry."
                : "GitHub no longer lists it, so it cannot be selected."} />
            <RadioListItem value="out_of_scope" label="Mark out of scope"
              description="Do not collect it, and record why." />
          </RadioList>
          {decision === "selected" && (
            <>
              {items.length > 0 && (
                <Selector label="Program scope entry" value={chosen?.id} isRequired isDisabled={busy}
                  description="Entries that are in scope today."
                  options={items.map((entry) => ({
                    value: entry.id, label: entry.name, description: scopeKinds[entry.kind],
                  }))}
                  onChange={(value) => { setEntryId(value); setFailure(undefined); }}
                  status={scopeEntryFailure
                    ? { type: "error", message: scopeEntryFailure }
                    : submitted && !chosen ? { type: "error", message: "Choose a scope entry." } : undefined} />
              )}
              {noScopeEntries && (
                <EmptyState
                  isCompact
                  headingLevel={3}
                  title="No scope entries yet"
                  description="Add one here to select this repository."
                  actions={(
                    <Button
                      ref={addScopeButtonRef}
                      label="Add scope entry"
                      variant="secondary"
                      isDisabled={busy}
                      onClick={openAddScope}
                    />
                  )}
                />
              )}
              {entries.status === "unavailable" && !createdEntry && (
                <Text as="p" color="secondary">Program scope entries could not be read.</Text>
              )}
              <ScopePageActions label="scope entries" status={entries.status}
                hasOlder={(entries.page?.nextBefore ?? null) !== null} disabled={busy}
                load={() => void entries.load(entries.page?.nextBefore ?? null)} />
            </>
          )}
          {decision === "out_of_scope" && (
            <TextArea label="Reason" value={reason} onChange={setReason} isRequired isDisabled={busy}
              description={`Up to ${SHORT_REASON_MAX.toLocaleString("en-US")} characters.`}
              status={submitted && missing ? { type: "error", message: missing } : undefined} />
          )}
        </>
      )}
    </FormDrawer>
  );
}
