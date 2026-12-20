import { evidenceText } from "../evidence/messages";
import { useTranslation } from "react-i18next";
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
import { FormSection } from "../ui/forms/FormSection";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { AnswerFields, answersFor, emptyRow } from "./AnswerFields";
import { submitForm, titles, type Evidence, type Kind } from "./transport";

function failureMessage(error: unknown) {
  if (error instanceof ApiError) {
    if (error.code === "request_id_reused") return evidenceText("evidence.thisRequestWasAlreadyUsedCheckDocuments");
    if (error.status === 422) return evidenceText("evidence.chooseTodayOrAnEarlierDate");
    if (error.status === 415) return evidenceText("evidence.thisWorkspaceMustAllowPlainTextDocuments");
    if (error.status === 413) return evidenceText("evidence.theFormExceedsTheDocumentSizeLimit");
    if (error.status === 409 || error.status === 404) return evidenceText("evidence.aControlChangedOrIsUnavailableCheck");
    if (error.status === 400) return evidenceText("evidence.checkTheEvidenceDateControlsAndRequired");
    if (error.status === 503) return evidenceText("evidence.privateDocumentStorageIsUnavailable");
  }
  return evidenceText("evidence.couldNotConfirmTheSubmissionRetryWithout");
}

export default function EvidenceFormDrawer({ access, onClose }: { access: WorkspaceAccess; onClose: () => void }) {
  const { t } = useTranslation("evidence-connectors");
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
      if (error instanceof ApiError && error.code === "request_id_reused") retry.current = null;
      if (isAuthError(error)) onAccessChange(error);
      if (error instanceof ApiError && (error.status === 404 || error.status === 409)) void choices.refetch();
    },
  });
  const busy = save.isPending;
  const values = drafts[kind] ?? {};
  const na = marks[kind] ?? false;
  const controls = choices.controls.filter((control) => ids.includes(control.id)).map(({ id, revision }) => ({ id, revision }));
  const controlsProblem = !ids.length || ids.length > 50 ? t("evidence.chooseBetween1And50Controls")
    : controls.length !== ids.length ? t("evidence.chooseAvailableControls") : null;
  const disabledReason = choices.isDenied ? t("evidence.youCannotSelectControls")
    : choices.isLoading ? t("evidence.loadingControls")
    : choices.isLoadError ? t("evidence.retryLoadingControlsBeforeSaving")
    : !choices.controls.length ? (choices.hasNextPage ? t("evidence.loadMoreControlsToFindOneYou") : t("evidence.youNeedAnAvailableControlToSave"))
    : undefined;
  const dateProblem = !date || !isControlDate(date) || date > todayUtcIso() ? t("evidence.chooseTodayOrAnEarlierDate") : null;

  function submit() {
    setSubmitted(true);
    const answers = answersFor({ kind, na, values, rows });
    if (disabledReason || busy || !answers || !date || dateProblem || controlsProblem) return;
    save.mutate({ evidenceOn: date, controls, answers }, {
      onSuccess: (receipt) => {
        invalidateAfterDocumentPin(client, access, receipt, ids);
        void client.invalidateQueries({ queryKey: evidenceDocumentKeys.lists(access) });
        onClose();
        toast.done(evidenceText("evidence.evidenceFormSavedAndLinkedToThe"));
        onNavigateSearch(documentSearch(receipt.documentId));
      },
    });
  }

  return (
    <FormDrawer inlineFooterActions="share" title={t("evidence.newEvidenceForm")} size="wide" onClose={onClose} onSubmit={submit} submitLabel={t("evidence.saveEvidence")} disabledReason={disabledReason}
      isSubmitting={busy} isDirty={dirty} onFormChange={() => setDirty(true)}
      error={save.isError ? failureMessage(save.error) : undefined}>
      <FormSection title={t("evidence.basics")} description={t("evidence.saveARestrictedDocumentAndPinIt")}>
      <Selector label={t("evidence.form")} value={kind} options={Object.entries(titles).map(([value, label]) => ({ value, label }))}
        isDisabled={busy} onChange={(value) => {
          if (value && Object.hasOwn(titles, value)) {
            setKind(value as Kind);
            setSubmitted(false);
            save.reset();
          }
        }} />
      <ControlPinFields label={t("evidence.controls")} {...choices}
        onFetchNextPage={() => void choices.fetchNextPage()} onRetryLoad={() => void choices.refetch()}
        selectedIds={ids} onSelectIds={(next) => { setIds(next); setDirty(true); }}
        evidenceOn={date} onEvidenceOnChange={(next) => { setDate(next); setDirty(true); }}
        controlsProblem={submitted ? controlsProblem : null} evidenceOnProblem={submitted ? dateProblem : null}
        showDateWhenEmpty isDisabled={busy} />
      </FormSection>
      <FormSection title={t("evidence.answers")}>
      <CheckboxInput label={t("evidence.notApplicable")} value={na} isDisabled={busy}
        description={t("evidence.theReasonStaysOnFileAndDoes")}
        onChange={(value) => { setMarks({ ...marks, [kind]: value }); setDirty(true); setSubmitted(false); }} />
      <AnswerFields key={kind} kind={kind} na={na} values={values} rows={rows} submitted={submitted} busy={busy}
        setValues={(next) => { setDrafts({ ...drafts, [kind]: next }); setDirty(true); }}
        setRows={(next) => { setRows(next); setDirty(true); }} />
      </FormSection>
    </FormDrawer>
  );
}
