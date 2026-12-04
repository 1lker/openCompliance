import { AlertDialog } from "@astryxdesign/core/AlertDialog";
import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Drawer, DrawerHeader } from "@astryxdesign/core/Drawer";
import { FormLayout } from "@astryxdesign/core/FormLayout";
import { HStack } from "@astryxdesign/core/HStack";
import { Layout, LayoutContent, LayoutFooter } from "@astryxdesign/core/Layout";
import { RadioList, RadioListItem } from "@astryxdesign/core/RadioList";
import { Selector } from "@astryxdesign/core/Selector";
import { Text } from "@astryxdesign/core/Text";
import { TextArea } from "@astryxdesign/core/TextArea";
import { useCallback, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { ScopePageActions } from "../program-scope/ScopeRecords";
import { listScopeEntries, scopeKinds, trimProgramText } from "../program-scope/transport";
import { useScopeRecords } from "../program-scope/useScopeRecords";
import {
  REASON_MAX_CHARS,
  type DecisionFailure,
  type NotCovered,
  type Repository,
  type RepositoryDecision,
  type RepositoryDecisionInput,
} from "./repositories";
import type { Decided } from "./useRepositories";

const TITLE = "Decide repository";
const FORM_ID = "repository-decision-form";

const guidance: Record<NotCovered["change"], string | null> = {
  undecided: null,
  no_scope_entry: "It was selected when this deployment upgraded and still needs a Program scope entry.",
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
  const [confirmingDiscard, setConfirmingDiscard] = useState(false);

  const read = useCallback(
    (before: string | null, signal: AbortSignal) => listScopeEntries(access, before, signal),
    [access],
  );
  const entries = useScopeRecords(read, onAccessError);
  const items = entries.page?.items ?? [];
  const chosen = items.find((entry) => entry.id === entryId);
  const trimmedReason = trimProgramText(reason);
  const reasonLength = [...trimmedReason].length;

  const missing = decision === "" ? "Choose a decision."
    : decision === "selected" ? (chosen ? "" : "Choose a scope entry.")
    : reasonLength === 0 ? "Enter a reason."
    : reasonLength > REASON_MAX_CHARS ? `Use up to ${REASON_MAX_CHARS.toLocaleString("en-US")} characters.` : "";
  const dirty = decision !== initial
    || (decision === "selected" && entryId !== (repository.scopeEntry?.id ?? ""))
    || (decision === "out_of_scope" && trimmedReason !== trimProgramText(repository.reason ?? ""));
  const scopeEntryFailure = failure?.field === "scopeEntry" ? failure.message : undefined;
  const bannerFailure = failure && !failure.field ? failure.message : undefined;
  const guide = change ? guidance[change.change] : null;

  function requestClose() {
    if (busy) return;
    if (dirty) setConfirmingDiscard(true);
    else onClose();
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
    <>
      <Drawer isOpen onOpenChange={(open) => { if (!open) requestClose(); }} label={TITLE} purpose="form"
        experimental={{ isFullWidthOnMobile: true }}>
        <Layout
          header={(
            <DrawerHeader
              title={TITLE}
              subtitle={`Saves your decision for ${repository.fullName}. It is recorded in Activity.`}
              onOpenChange={(open) => { if (!open) requestClose(); }}
            />
          )}
          content={(
            <LayoutContent>
              <form id={FORM_ID} noValidate onSubmit={(event) => { event.preventDefault(); void submit(); }}>
                <FormLayout defaultOptionality="required">
                  {bannerFailure && <Banner status="error" role="alert" collapsible={false} title={bannerFailure} />}
                  {guide && <Text as="p" color="secondary">{guide}</Text>}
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
                        <Selector label="Program scope entry" value={chosen?.id} isRequired isDisabled={busy} width="100%"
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
                      description={`Up to ${REASON_MAX_CHARS.toLocaleString("en-US")} characters.`}
                      status={submitted && missing ? { type: "error", message: missing } : undefined} />
                  )}
                </FormLayout>
              </form>
            </LayoutContent>
          )}
          footer={(
            <LayoutFooter hasDivider>
              <HStack gap={2} justify="end" vAlign="center" wrap="wrap">
                {missing && <Text type="supporting" color="secondary">{missing}</Text>}
                <Button label="Cancel" variant="ghost" isDisabled={busy} onClick={requestClose} />
                <Button label={submitLabels[decision || "none"]} variant="primary" onClick={() => void submit()}
                  isLoading={busy} isDisabled={missing !== "" || busy} />
              </HStack>
            </LayoutFooter>
          )}
        />
      </Drawer>
      <AlertDialog isOpen={confirmingDiscard} onOpenChange={setConfirmingDiscard}
        title="Discard changes?" description={`What you entered in ${TITLE} will be lost.`}
        actionLabel="Discard changes" cancelLabel="Keep editing"
        onAction={() => { setConfirmingDiscard(false); onClose(); }} />
    </>
  );
}
