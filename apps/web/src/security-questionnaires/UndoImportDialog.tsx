import { Text } from "@astryxdesign/core/Text";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { useTranslation } from "react-i18next";
import type { ApiError, WorkspaceAccess } from "../api";
import { ControlScopeError } from "../controls/transport";
import { formatInlineCount } from "../i18n/privacy";
import { isAuthError } from "../shared/apiError";
import { withRequestTimeout } from "../shared/timeouts";
import { DateText } from "../ui/DateText";
import { useActionToast } from "../ui/feedback";
import { ContentStack, Facts } from "../ui/layout";
import { ConfirmDialog } from "../ui/overlay/Dialogs";
import { answerImportQuery, refreshAnswers } from "./queries";
import { undoAnswerImport, type QuestionnaireAnswer } from "./transport";

/** What undoing does to the library, in the order a person asks: what goes, what comes back and what stays. */
const EFFECTS = ["removed", "restored", "kept"] as const;

/** DESIGN.md pattern 11 (confirm): undoes the import an answer came from, after saying what that does to the library now. */
export default function UndoImportDialog({ access, entry, onClose, onAuthFailure }: {
  access: WorkspaceAccess;
  /** An answer of the import; null while the dialog is closed. */
  entry: QuestionnaireAnswer | null;
  onClose: () => void;
  onAuthFailure: (error?: ApiError) => void;
}) {
  const { t } = useTranslation("privacy");
  const queryClient = useQueryClient();
  const toast = useActionToast();
  const [failed, setFailed] = useState(false);
  const importId = entry?.origin?.importId ?? "";
  const effect = useQuery({ ...answerImportQuery(access, importId), enabled: importId !== "" });

  function close() {
    setFailed(false);
    onClose();
  }

  const undo = useMutation({
    mutationFn: () => undoAnswerImport(access, importId, withRequestTimeout()),
    onSuccess: () => {
      toast.done(t("questionnaires.import.undone"));
      close();
    },
    onError: (failure) => {
      if (isAuthError(failure)) onAuthFailure(failure);
      else if (failure instanceof ControlScopeError) onAuthFailure();
      else setFailed(true);
    },
    // Also after a failure: the reply may have been lost after the import was undone.
    onSettled: () => refreshAnswers(queryClient, access),
  });

  return (
    <ConfirmDialog
      isOpen={entry !== null}
      title={t("questionnaires.import.undoConfirm")}
      description={(
        <ContentStack>
          {entry?.origin && (
            <Facts placement="peek" items={[
              { label: t("questionnaires.import.givenTo"), value: <bdi>{entry.origin.givenTo}</bdi> },
              { label: t("questionnaires.import.answeredOn"), value: <DateText value={entry.origin.answeredOn} /> },
              ...(effect.data ? EFFECTS.filter((key) => effect.data[key] > 0)
                .map((key) => ({ label: t(`questionnaires.import.effect.${key}`), value: formatInlineCount(effect.data[key]) })) : []),
            ]} />
          )}
          {effect.data && effect.data.inUse > 0 && (
            <Text>{t("questionnaires.import.effect.inUse", { count: effect.data.inUse, value: formatInlineCount(effect.data.inUse) })}</Text>
          )}
        </ContentStack>
      )}
      cancelLabel={t("actions.cancel")}
      actionLabel={t("questionnaires.import.undo")}
      actionVariant="destructive"
      isBusy={undo.isPending}
      isChecking={!effect.data || effect.isFetching}
      error={failed ? t("questionnaires.import.undoFailed") : effect.isError ? t("questionnaires.import.readFailed") : undefined}
      onClose={() => { if (!undo.isPending) close(); }}
      onConfirm={() => {
        setFailed(false);
        undo.mutate();
      }}
    />
  );
}
