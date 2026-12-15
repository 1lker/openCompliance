import type { ISODateString } from "@astryxdesign/core/Calendar";
import { CheckboxInput } from "@astryxdesign/core/CheckboxInput";
import { Selector } from "@astryxdesign/core/Selector";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { isControlDate } from "../controls/transport";
import { invalidateAfterDocumentPin } from "../controls/useDocumentPinAction";
import { ControlPinFields, todayUtcIso, usePinControlChoices } from "../evidence-documents/controlPinning";
import { evidenceDocumentKeys } from "../evidence-documents/queries";
import { documentSearch } from "../evidence-documents/route";
import { useWorkspaceRoute } from "../routes/workspaceRouteContext";
import { ApiError, isAuthError } from "../shared/apiError";
import { createRequestId } from "../shared/requestId";
import { useActionToast } from "../ui/feedback";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { AnswerFields, answersFor, emptyRow } from "./AnswerFields";
import { submitForm, titles, type Evidence, type Kind } from "./transport";

function failureMessage(error: unknown) {
  if (error instanceof ApiError) {
    if (error.status === 415) return "This workspace must allow plain text documents to store forms.";
    if (error.status === 413) return "The form exceeds the document size limit. Shorten your answers.";
    if (error.status === 409 || error.status === 404) return "A control changed or is unavailable. Check your selection and try again.";
    if (error.status === 400) return "Check the evidence date, controls and required answers.";
    if (error.status === 503) return "Private document storage is unavailable.";
  }
  return "Could not confirm the submission. Retry without changing the form to avoid creating a duplicate.";
}

export default function EvidenceFormDrawer({ access, onClose }: { access: WorkspaceAccess; onClose: () => void }) {
  const { onNavigateSearch, onAccessChange } = useWorkspaceRoute();
  const client = useQueryClient();
  const toast = useActionToast();
  const choices = usePinControlChoices(access, true, onAccessChange);
  const [kind, setKind] = useState<Kind>("board_minutes");
  const [drafts, setDrafts] = useState<Partial<Record<Kind, Record<string, string>>>>({});
  const [marks, setMarks] = useState<Partial<Record<Kind, boolean>>>({});
  const [rows, setRows] = useState([emptyRow(1)]);
  const [ids, setIds] = useState<string[]>([]);
  const [date, setDate] = useState<ISODateString | undefined>(todayUtcIso);
  const [submitted, setSubmitted] = useState(false);
  const [dirty, setDirty] = useState(false);
  const retry = useRef<{ key: string; id: string } | null>(null);
  const save = useMutation({
    mutationFn: (evidence: Evidence) => {
      const key = JSON.stringify(evidence);
      if (retry.current?.key !== key) retry.current = { key, id: createRequestId("form") };
      return submitForm(access, retry.current.id, evidence);
    },
    onError: (error) => {
      if (isAuthError(error)) onAccessChange(error);
      if (error instanceof ApiError && (error.status === 404 || error.status === 409)) void choices.refetch();
    },
  });
  const busy = save.isPending;
  const values = drafts[kind] ?? {};
  const na = marks[kind] ?? false;
  const controls = choices.controls.filter((control) => ids.includes(control.id)).map(({ id, revision }) => ({ id, revision }));
  const controlsProblem = !ids.length || ids.length > 50 ? "Choose between 1 and 50 controls."
    : controls.length !== ids.length ? "Choose available controls." : null;
  const dateProblem = !date || !isControlDate(date) || date > todayUtcIso() ? "Choose today or an earlier date." : null;

  function submit() {
    setSubmitted(true);
    const answers = answersFor({ kind, na, values, rows });
    if (busy || !answers || !date || dateProblem || controlsProblem) return;
    save.mutate({ evidenceOn: date, controls, answers }, {
      onSuccess: (receipt) => {
        invalidateAfterDocumentPin(client, access, receipt, ids);
        void client.invalidateQueries({ queryKey: evidenceDocumentKeys.lists(access) });
        onClose();
        toast.done("Evidence form saved and linked to the selected controls.");
        onNavigateSearch(documentSearch(receipt.documentId));
      },
    });
  }

  return (
    <FormDrawer title="New evidence form" size="wide" onClose={onClose} onSubmit={submit} submitLabel="Submit evidence"
      subtitle="Save a restricted document and pin it to the selected controls. Leave out passwords and other secrets."
      isSubmitting={busy} isDirty={dirty} onFormChange={() => setDirty(true)}
      error={save.isError ? failureMessage(save.error) : undefined}>
      <Selector label="Form" value={kind} options={Object.entries(titles).map(([value, label]) => ({ value, label }))}
        isDisabled={busy} onChange={(value) => {
          if (value && Object.hasOwn(titles, value)) {
            setKind(value as Kind);
            setSubmitted(false);
            save.reset();
          }
        }} />
      <ControlPinFields label="Controls" {...choices}
        onFetchNextPage={() => void choices.fetchNextPage()} onRetryLoad={() => void choices.refetch()}
        selectedIds={ids} onSelectIds={(next) => { setIds(next); setDirty(true); }}
        evidenceOn={date} onEvidenceOnChange={(next) => { setDate(next); setDirty(true); }}
        controlsProblem={submitted ? controlsProblem : null} evidenceOnProblem={submitted ? dateProblem : null}
        showDateWhenEmpty isDisabled={busy} />
      <CheckboxInput label="Not applicable" value={na} isDisabled={busy}
        description="Only the reason will be saved in place of the answers."
        onChange={(value) => { setMarks({ ...marks, [kind]: value }); setDirty(true); setSubmitted(false); }} />
      <AnswerFields key={kind} kind={kind} na={na} values={values} rows={rows} submitted={submitted} busy={busy}
        setValues={(next) => { setDrafts({ ...drafts, [kind]: next }); setDirty(true); }}
        setRows={(next) => { setRows(next); setDirty(true); }} />
    </FormDrawer>
  );
}
