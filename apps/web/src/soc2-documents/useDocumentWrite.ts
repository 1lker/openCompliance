import { useEffect, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import { ControlScopeError } from "../controls/transport";
import { ApiError, apiErrorCode } from "../shared/apiError";
import { createRequestId } from "../shared/requestId";
import { saveOverRead } from "../shared/savedChanges";
import { withRequestTimeout } from "../shared/timeouts";
import type { WorkspaceAccess } from "../api";
import { readSoc2Document, reviseSoc2Document, type Soc2Document, type Soc2Revision } from "./transport";

/** A refused write of a SOC 2 document, by the message its form shows. */
type Refusal = "refusal.invalid" | "refusal.incomplete" | "refusal.recordsChanged" | "refusal.periodOpen"
  | "refusal.failed";

function refusalOf(failure: unknown): Refusal {
  const code = apiErrorCode(failure);
  if (code === "soc2_document_incomplete") return "refusal.incomplete";
  if (code === "soc2_document_records_changed") return "refusal.recordsChanged";
  if (code === "soc2_document_period_open") return "refusal.periodOpen";
  return failure instanceof ApiError && failure.status === 400 ? "refusal.invalid" : "refusal.failed";
}

/**
 * Saves a form over the document it was opened on. Each save writes the whole document, so a colleague's save of
 * another part is no reason to refuse this one: `inputOver` puts the form's part over the document as it is saved
 * now. A change to the form's own part, or an approval that this save would set aside, is a `RecordChangedError`.
 */
export function reviseOver({ access, opened, inputOver, changesPart, requestId, signal }: {
  access: WorkspaceAccess;
  opened: Soc2Document;
  inputOver: (read: Soc2Document) => Soc2Revision;
  changesPart: (saved: Soc2Document) => boolean;
  requestId: string;
  signal: AbortSignal;
}): Promise<Soc2Document> {
  return saveOverRead({
    opened,
    save: (read) => reviseSoc2Document(
      access, opened.id, inputOver(read), read === opened ? requestId : createRequestId("soc2-document"), signal,
    ),
    reload: () => readSoc2Document(access, opened.id, null, signal),
    changesForm: (saved) => changesPart(saved) || approvedSince(opened, saved),
  });
}

/** Whether the document was approved after the form opened on its draft. */
export function approvedSince(opened: Soc2Document, saved: Soc2Document): boolean {
  return opened.state === "draft" && saved.state !== "draft";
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
