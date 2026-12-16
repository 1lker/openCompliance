import { useTranslation } from "react-i18next";
import { formatNumber } from "../i18n";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { useEffect, useRef, useState, type RefObject } from "react";
import type { WorkspaceAccess } from "../api";
import { myWorkKeys } from "../my-work/queries";
import { ApiError } from "../shared/apiError";
import { codePointLength, trimProgramText } from "../shared/decoders";
import { TEXT_MAX } from "../shared/limits";
import { createRequestId } from "../shared/requestId";
import { withRequestTimeout } from "../shared/timeouts";
import { useActionToast } from "../ui/feedback";
import { ReasonDialog } from "../ui/overlay/Dialogs";
import { invalidateIso27001Readiness, riskRegisterKeys } from "./queries";
import { closeRisk, reopenRisk, type Risk } from "./transport";

export type RiskClosureMode = "close" | "reopen";

/**
 * Reason-capturing dialog for closing an open risk or reopening a closed risk.
 * Uses idempotent request IDs and optimistic revision concurrency (`expectedRevision`).
 */
export default function RiskClosureDialog({
  access,
  risk,
  mode,
  isOpen,
  returnFocusFallbackRef,
  onUpdated,
  onScopeFailure,
  onClose,
}: {
  access: WorkspaceAccess;
  risk: Risk;
  mode: RiskClosureMode;
  isOpen: boolean;
  returnFocusFallbackRef?: RefObject<HTMLElement | null>;
  onUpdated: (risk: Risk) => void;
  onScopeFailure: (failure: unknown) => boolean;
  onClose: () => void;
}) {
  const { t } = useTranslation("policies-risks-checks");
  const queryClient = useQueryClient();
  const toast = useActionToast();
  const [reason, setReason] = useState("");
  const [reasonError, setReasonError] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const pending = useRef(false);
  const requests = useRef(new Map<string, string>());
  const controllerRef = useRef<AbortController | null>(null);

  useEffect(() => () => {
    controllerRef.current?.abort();
    controllerRef.current = null;
  }, []);

  const mutation = useMutation({
    mutationFn: ({ trimmedReason, requestId, signal }: {
      trimmedReason: string;
      requestId: string;
      signal: AbortSignal;
    }) => (mode === "close"
      ? closeRisk(access, risk, trimmedReason, requestId, signal)
      : reopenRisk(access, risk, trimmedReason, requestId, signal)),
    onSuccess: (updated) => {
      onUpdated(updated);
      void queryClient.invalidateQueries({ queryKey: riskRegisterKeys.riskLists(access) });
      void queryClient.invalidateQueries({ queryKey: riskRegisterKeys.revisions(access, updated.id), exact: true });
      void queryClient.invalidateQueries({ queryKey: myWorkKeys.all(access) });
      void invalidateIso27001Readiness(queryClient, access);
    },
  });

  async function handleSubmit() {
    if (pending.current) return;
    const trimmedReason = trimProgramText(reason);
    if (!trimmedReason || trimmedReason.includes("\0") || codePointLength(trimmedReason) > TEXT_MAX) {
      setReasonError(t("risks.invalidReason", { limit: formatNumber(TEXT_MAX) }));
      return;
    }
    setReasonError("");
    setError("");
    const key = JSON.stringify([risk.id, risk.revision, mode, trimmedReason]);
    const requestId = requests.current.get(key) ?? createRequestId();
    requests.current.set(key, requestId);

    const controller = new AbortController();
    controllerRef.current = controller;
    pending.current = true;
    setBusy(true);
    try {
      await mutation.mutateAsync({
        trimmedReason,
        requestId,
        signal: withRequestTimeout(controller.signal),
      });
      if (controller.signal.aborted) return;
      requests.current.delete(key);
      toast.done(mode === "close" ? t("risks.closureSaved") : t("risks.reopeningSaved"));
      onClose();
    } catch (failure: unknown) {
      if (controller.signal.aborted) return;
      if (onScopeFailure(failure)) return;
      const code = failure instanceof ApiError ? failure.code : undefined;
      const status = failure instanceof ApiError ? failure.status : undefined;
      if (code === "request_id_reused") {
        requests.current.delete(key);
        setError(t("risks.closureConflict"));
      } else if (status === 409 && code === "revision_changed") {
        setError(t("risks.closureReassessed"));
      } else if (status === 409 && code === "risk_already_closed") {
        setError(t("risks.alreadyClosed"));
      } else if (status === 409 && code === "risk_not_closed") {
        setError(t("risks.alreadyOpen"));
      } else if (status === 400 && (code === "reason_required" || code === "invalid_request")) {
        setReasonError(t("risks.invalidReason", { limit: formatNumber(TEXT_MAX) }));
      } else {
        setError(mode === "close" ? t("risks.closeFailed") : t("risks.reopenFailed"));
      }
    } finally {
      pending.current = false;
      if (!controller.signal.aborted) setBusy(false);
    }
  }

  return (
    <ReasonDialog
      isOpen={isOpen}
      onClose={() => { if (!busy) onClose(); }}
      title={mode === "close" ? t("risks.closeRisk") : t("risks.reopenRisk")}
      subtitle={risk.title}
      consequence={mode === "close"
        ? t("risks.closeEffect")
        : t("risks.reopenEffect")}
      reasonLabel={mode === "close" ? t("risks.closureReason") : t("risks.reopenReason")}
      reasonPlaceholder={mode === "close"
        ? t("risks.explainClosure")
        : t("risks.explainReopening")}
      reasonValue={reason}
      onReasonChange={(value) => {
        setReason(value);
        if (reasonError) setReasonError("");
        if (error) setError("");
      }}
      reasonError={reasonError || undefined}
      actionLabel={mode === "close" ? t("risks.closeRisk") : t("risks.reopenRisk")}
      actionVariant={mode === "close" ? "destructive" : "primary"}
      isSubmitting={busy}
      error={error || undefined}
      returnFocusFallbackRef={returnFocusFallbackRef}
      onSubmit={() => void handleSubmit()}
    />
  );
}
