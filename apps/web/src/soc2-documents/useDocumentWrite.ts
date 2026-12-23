import { useEffect, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import { ControlScopeError } from "../controls/transport";
import { ApiError, apiErrorCode } from "../shared/apiError";
import { createRequestId } from "../shared/requestId";
import { withRequestTimeout } from "../shared/timeouts";
import type { Soc2Document } from "./transport";

/** A refused write of a SOC 2 document, by the message its form shows. */
type Refusal = "refusal.changed" | "refusal.invalid" | "refusal.incomplete" | "refusal.recordsChanged" | "refusal.periodOpen"
  | "refusal.failed";

function refusalOf(failure: unknown): Refusal {
  const code = apiErrorCode(failure);
  if (code === "revision_changed") return "refusal.changed";
  if (code === "soc2_document_incomplete") return "refusal.incomplete";
  if (code === "soc2_document_records_changed") return "refusal.recordsChanged";
  if (code === "soc2_document_period_open") return "refusal.periodOpen";
  return failure instanceof ApiError && failure.status === 400 ? "refusal.invalid" : "refusal.failed";
}

/**
 * One form's write of a SOC 2 document. The same content sent again keeps its request ID, so a retry after a lost
 * answer never saves twice; a session or role refusal goes to `onAccessChange`.
 */
export function useDocumentWrite({ onSaved, onAccessChange, onRefused }: {
  onSaved: (document: Soc2Document) => void;
  onAccessChange: (error?: ApiError) => void;
  /** Takes a refusal the form answers itself: return true to show no message for it. */
  onRefused?: (failure: unknown) => boolean;
}) {
  const { t } = useTranslation("soc2-documents");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<Refusal | null>(null);
  const controller = useRef<AbortController | null>(null);
  const request = useRef<{ key: string; id: string } | undefined>(undefined);
  useEffect(() => () => controller.current?.abort(), []);

  function run(input: object, send: (requestId: string, signal: AbortSignal) => Promise<Soc2Document>) {
    if (busy) return;
    const key = JSON.stringify(input);
    if (request.current?.key !== key) request.current = { key, id: createRequestId("soc2-document") };
    const current = new AbortController();
    controller.current = current;
    setBusy(true);
    setError(null);
    void send(request.current.id, withRequestTimeout(current.signal)).then(
      (document) => {
        if (!current.signal.aborted) onSaved(document);
      },
      (failure: unknown) => {
        if (current.signal.aborted) return;
        if (failure instanceof ApiError && (failure.status === 401 || failure.status === 403)) onAccessChange(failure);
        else if (failure instanceof ControlScopeError) onAccessChange();
        else if (!onRefused?.(failure)) {
          if (apiErrorCode(failure) === "request_id_reused") request.current = undefined;
          setError(refusalOf(failure));
        }
      },
    ).finally(() => {
      if (!current.signal.aborted) setBusy(false);
    });
  }

  return { busy, run, error: error ? t(error) : "", clearError: () => setError(null) };
}
