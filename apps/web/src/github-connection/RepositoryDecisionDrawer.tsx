import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { RadioList, RadioListItem } from "@astryxdesign/core/RadioList";
import { Selector } from "@astryxdesign/core/Selector";
import { Text } from "@astryxdesign/core/Text";
import { TextArea } from "@astryxdesign/core/TextArea";
import { useCallback, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { personInSentence, ScopePageActions } from "../program-scope/ScopeRecords";
import { listScopeEntries, scopeKinds } from "../program-scope/transport";
import { useScopeRecords } from "../program-scope/useScopeRecords";
import { codePointLength, trimProgramText } from "../shared/decoders";
import { SHORT_REASON_MAX } from "../shared/limits";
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
  no_scope_entry: "It was selected when this deployment upgraded and still needs a Program scope entry.",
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
          ) : "Selected when this deployment upgraded"}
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

  const read = useCallback(
    (before: string | null, signal: AbortSignal) => listScopeEntries(access, before, signal),
    [access],
  );
  const entries = useScopeRecords(read, onAccessError);
  const items = entries.page?.items ?? [];
  const chosen = items.find((entry) => entry.id === entryId);
  const trimmedReason = trimProgramText(reason);
  const reasonLength = codePointLength(trimmedReason);

  const missing = decision === "" ? "Choose a decision."
    : decision === "selected" ? (chosen ? "" : "Choose a scope entry.")
    : reasonLength === 0 ? "Enter a reason."
    : reasonLength > SHORT_REASON_MAX ? `Use up to ${SHORT_REASON_MAX.toLocaleString("en-US")} characters.` : "";
  const dirty = decision !== initial
    || (decision === "selected" && entryId !== (repository.scopeEntry?.id ?? ""))
    || (decision === "out_of_scope" && trimmedReason !== trimProgramText(repository.reason ?? ""));
  const scopeEntryFailure = failure?.field === "scopeEntry" ? failure.message : undefined;
  const bannerFailure = failure && !failure.field ? failure.message : undefined;
  const guide = change ? guidance[change.change] : null;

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
    <FormDrawer title={TITLE} size="wide" onClose={onClose} onSubmit={() => void submit()}
      subtitle={`Saves your decision for ${repository.fullName}. It is recorded in Activity.`}
      submitLabel={submitLabels[decision || "none"]} isSubmitting={busy} isDirty={dirty}
      disabledReason={missing || undefined} error={bannerFailure}>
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
          {entries.status === "ready" && items.length === 0 && (
            <Text as="p" color="secondary">No scope entries yet. Add an entry in Program scope first.</Text>
          )}
          {entries.status === "unavailable" && (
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
    </FormDrawer>
  );
}
