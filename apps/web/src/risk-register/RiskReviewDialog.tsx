import { TextArea } from "@astryxdesign/core/TextArea";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { useEffect, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import type { WorkspaceAccess } from "../api";
import { formatNumber } from "../i18n";
import { myWorkKeys } from "../my-work/queries";
import { ApiError } from "../shared/apiError";
import { codePointLength, trimProgramText } from "../shared/decoders";
import { TEXT_MAX } from "../shared/limits";
import { createRequestId } from "../shared/requestId";
import { aYearFromToday } from "../shared/reviewDates";
import { withRequestTimeout } from "../shared/timeouts";
import { DateField, toDateValue } from "../ui/DateField";
import { useActionToast } from "../ui/feedback";
import { FormDialog } from "../ui/overlay/Dialogs";
import { invalidateIso27001Readiness, riskRegisterKeys } from "./queries";
import { isFutureReviewDate, recordRiskReview, type Risk, type RiskReviewKind } from "./transport";

/** Records a review of an open risk (`reviewed`), or changes only the day of its next one (`scheduled`). */
export default function RiskReviewDialog({ access, risk, kind, onUpdated, onScopeFailure, onClose }: {
  access: WorkspaceAccess;
  risk: Risk;
  kind: RiskReviewKind;
  onUpdated: (risk: Risk) => void;
  onScopeFailure: (failure: unknown) => boolean;
  onClose: () => void;
}) {
  const { t } = useTranslation("policies-risks-checks");
  const queryClient = useQueryClient();
  const toast = useActionToast();
  const isReview = kind === "reviewed";
  const [note, setNote] = useState("");
  const [nextReviewOn, setNextReviewOn] = useState(() => (
    toDateValue((isReview ? null : risk.review?.nextReviewOn) ?? aYearFromToday())
  ));
  const [noteError, setNoteError] = useState("");
  const [dateError, setDateError] = useState("");
  const [error, setError] = useState("");
  const request = useRef<{ key: string; id: string } | null>(null);
  const controller = useRef<AbortController | null>(null);
  useEffect(() => () => controller.current?.abort(), []);

  const mutation = useMutation({
    mutationFn: ({ input, requestId, signal }: {
      input: Parameters<typeof recordRiskReview>[2]; requestId: string; signal: AbortSignal;
    }) => recordRiskReview(access, risk, input, requestId, withRequestTimeout(signal)),
    onSuccess: (updated) => {
      onUpdated(updated);
      void queryClient.invalidateQueries({ queryKey: riskRegisterKeys.riskLists(access) });
      void queryClient.invalidateQueries({ queryKey: riskRegisterKeys.revisions(access, updated.id), exact: true });
      void queryClient.invalidateQueries({ queryKey: myWorkKeys.all(access) });
      void invalidateIso27001Readiness(queryClient, access);
    },
  });

  async function submit() {
    if (mutation.isPending) return;
    const text = trimProgramText(note);
    const isNoteInvalid = text.includes("\0") || codePointLength(text) > TEXT_MAX;
    const isDateInvalid = nextReviewOn !== undefined && !isFutureReviewDate(nextReviewOn);
    setNoteError(isNoteInvalid ? t("risks.invalidReviewNote", { limit: formatNumber(TEXT_MAX) }) : "");
    setDateError(isDateInvalid ? t("risks.invalidReviewDate") : "");
    setError("");
    if (isNoteInvalid || isDateInvalid) return;
    const input = { kind, note: text || null, nextReviewOn: nextReviewOn ?? null };
    const key = JSON.stringify(input);
    if (request.current?.key !== key) request.current = { key, id: createRequestId() };
    const active = new AbortController();
    controller.current = active;
    try {
      await mutation.mutateAsync({ input, requestId: request.current.id, signal: active.signal });
      if (active.signal.aborted) return;
      toast.done(isReview ? t("risks.reviewSaved") : t("risks.reviewDateSaved"));
      onClose();
    } catch (failure: unknown) {
      if (active.signal.aborted || onScopeFailure(failure)) return;
      const code = failure instanceof ApiError ? failure.code : undefined;
      if (code === "invalid_review_date") setDateError(t("risks.invalidReviewDate"));
      else if (code === "revision_changed") setError(t("risks.closureReassessed"));
      else if (code === "risk_closed") setError(t("risks.closedBeforeReview"));
      else if (code === "request_id_reused") {
        request.current = null;
        setError(t("risks.closureConflict"));
      } else setError(t("risks.reviewFailed"));
    }
  }

  return (
    <FormDialog
      title={isReview ? t("risks.markReviewed") : t("risks.changeReviewDate")}
      subtitle={risk.title}
      submitLabel={isReview ? t("risks.markReviewed") : t("risks.changeReviewDate")}
      isSubmitting={mutation.isPending}
      error={error || undefined}
      onSubmit={() => void submit()}
      onClose={onClose}
    >
      {isReview && (
        <TextArea
          label={t("risks.reviewNote")}
          value={note}
          rows={3}
          isOptional
          isDisabled={mutation.isPending}
          onChange={(value) => { setNote(value); setNoteError(""); setError(""); }}
          status={noteError ? { type: "error", message: noteError } : undefined}
        />
      )}
      <DateField
        label={t("risks.nextReview")}
        value={nextReviewOn}
        hasClear
        isOptional
        isDisabled={mutation.isPending}
        onChange={(value) => { setNextReviewOn(value); setDateError(""); setError(""); }}
        status={dateError ? { type: "error", message: dateError } : undefined}
      />
    </FormDialog>
  );
}
