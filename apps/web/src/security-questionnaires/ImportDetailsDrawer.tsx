import type { ISODateString } from "@astryxdesign/core/Calendar";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { useTranslation } from "react-i18next";
import type { ApiError, WorkspaceAccess } from "../api";
import { ControlScopeError } from "../controls/transport";
import { apiErrorCode, isAuthError } from "../shared/apiError";
import { trimProgramText } from "../shared/decoders";
import { withRequestTimeout } from "../shared/timeouts";
import { useActionToast, useServerError } from "../ui/feedback";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { stopUnlessDeferred } from "../ui/overlay/formAuthGuard";
import { ImportDetailFields, importDetailProblems, type ImportDetailProblems, type ImportDetails } from "./ImportDetailFields";
import { answerImportQuery, refreshAnswers, refreshQuestionnaires } from "./queries";
import { correctAnswerImport, type AnswerOrigin, type QuestionnaireAnswerImport } from "./transport";

/**
 * DESIGN.md pattern 2 (edit form): corrects who the answers of an import were given to and when. The correction shows on
 * every answer of the import and in open questionnaires that took one; a completed questionnaire stays as it was sent.
 */
export default function ImportDetailsDrawer({ access, importId, origin, onClose, onAuthFailure }: {
  access: WorkspaceAccess;
  importId: string;
  origin: AnswerOrigin;
  onClose: () => void;
  onAuthFailure: (error?: ApiError) => void;
}) {
  const { t } = useTranslation("privacy");
  const queryClient = useQueryClient();
  const toast = useActionToast();
  const current = useQuery(answerImportQuery(access, importId));
  // Only what the person changed, so a newer correction shows in the field they left alone.
  const [draft, setDraft] = useState<Partial<ImportDetails>>({});
  const [problems, setProblems] = useState<ImportDetailProblems>({});
  const [error, setError] = useState("");
  const serverError = useServerError(error && t(error), problems);
  const saved: ImportDetails = {
    givenTo: current.data?.givenTo ?? origin.givenTo,
    answeredOn: (current.data?.answeredOn ?? origin.answeredOn) as ISODateString,
  };
  const value = { ...saved, ...draft };

  const save = useMutation({
    mutationFn: ({ revision }: QuestionnaireAnswerImport) => correctAnswerImport(access, importId, {
      revision, givenTo: trimProgramText(value.givenTo), answeredOn: value.answeredOn ?? "",
    }, withRequestTimeout()),
    onSuccess: () => {
      refreshAnswers(queryClient, access);
      refreshQuestionnaires(queryClient, access);
      toast.done(t("questionnaires.import.corrected"));
      onClose();
    },
    onError: (failure) => {
      if (isAuthError(failure)) {
        onAuthFailure(failure);
        stopUnlessDeferred(onClose);
      } else if (failure instanceof ControlScopeError) {
        onAuthFailure();
        onClose();
      } else if (apiErrorCode(failure) === "stale_revision") {
        void current.refetch();
        setError("questionnaires.import.correctedElsewhere");
      } else setError("questionnaires.import.correctFailed");
    },
  });

  function submit() {
    if (save.isPending || !current.data) return;
    setError("");
    serverError.submitted();
    const next = importDetailProblems(value);
    setProblems(next);
    if (Object.keys(next).length === 0) save.mutate(current.data);
  }

  return (
    <FormDrawer
      title={t("questionnaires.import.editDetails")}
      subtitle={<bdi>{origin.givenInFile}</bdi>}
      onClose={() => { if (!save.isPending) onClose(); }}
      onSubmit={submit}
      cancelLabel={t("actions.cancel")}
      submitLabel={t("questionnaires.save")}
      isSubmitting={save.isPending}
      isSubmitDisabled={!current.data}
      isDirty={value.givenTo !== saved.givenTo || value.answeredOn !== saved.answeredOn}
      error={serverError.shown || (current.isError ? t("questionnaires.import.readFailed") : undefined)}
      onFormChange={serverError.edited}
    >
      <ImportDetailFields value={value} problems={problems} isDisabled={save.isPending || !current.data}
        onChange={(change) => setDraft((before) => ({ ...before, ...change }))} />
    </FormDrawer>
  );
}
