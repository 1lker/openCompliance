import { useQueryClient } from "@tanstack/react-query";
import { useEffect, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import type { WorkspaceAccess } from "../api";
import { ControlScopeError } from "../controls/transport";
import { invalidateAfterDocumentPin } from "../controls/useDocumentPinAction";
import { ApiError, apiErrorCode } from "../shared/apiError";
import { withRequestTimeout } from "../shared/timeouts";
import { useActionToast } from "../ui/feedback";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { ControlPicker, type NamedControl } from "../ui/pickers/ControlPicker";
import { changesEveryControl } from "../workspace-session/capabilities";
import { addAccessReviewEvidence, type AccessReviewDetail } from "./transport";
import { useMissingInput } from "../ui/forms/useMissingInput";

/** The stored document has one version, the review as it was signed off. */
const DOCUMENT_VERSION = 1;

/** DESIGN.md pattern 9: adds a signed-off review to a control as evidence, with the likely control already chosen. */
export function AddEvidenceDrawer({ access, detail, isOpen, onClose, onSaved, onAuthFailure }: {
  access: WorkspaceAccess;
  detail: AccessReviewDetail;
  isOpen: boolean;
  onClose: () => void;
  onSaved: (detail: AccessReviewDetail) => void;
  onAuthFailure: (error?: ApiError) => void;
}) {
  const { t } = useTranslation("access-reviews");
  const queryClient = useQueryClient();
  const toast = useActionToast();
  const linked = detail.evidence?.controls ?? [];
  const isLinked = (id: string) => linked.some((control) => control.id === id);
  // The suggested control names no owner, so it is offered only to a member who may change every control.
  const changesAll = changesEveryControl(access);
  const suggested = changesAll && detail.suggestedControl && !isLinked(detail.suggestedControl.id) ? detail.suggestedControl : null;
  const [control, setControl] = useState<NamedControl | null>(suggested);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const lifetime = useRef<AbortController | null>(null);

  useEffect(() => {
    if (!isOpen) return;
    const controller = new AbortController();
    lifetime.current = controller;
    setControl(suggested);
    setBusy(false);
    setError("");
    return () => controller.abort();
  }, [isOpen]);

  function refused(failure: unknown): boolean {
    if (failure instanceof ControlScopeError) onAuthFailure();
    else if (failure instanceof ApiError && (failure.status === 401 || failure.status === 403)) onAuthFailure(failure);
    else return false;
    return true;
  }

  function submit() {
    const signal = lifetime.current?.signal;
    if (!signal || !control || busy) return;
    setBusy(true);
    setError("");
    void addAccessReviewEvidence(access, detail.review.id, control.id, withRequestTimeout(signal)).then(
      (next) => {
        if (next.evidence) {
          invalidateAfterDocumentPin(queryClient, access,
            { documentId: next.evidence.documentId, version: DOCUMENT_VERSION }, [control.id]);
        }
        if (signal.aborted) return;
        toast.done(t("evidenceToast", { control: control.title }));
        onSaved(next);
      },
      (failure: unknown) => {
        if (signal.aborted || refused(failure)) return;
        const code = apiErrorCode(failure);
        if (code === "control_retired") setError(t("evidenceControlRetired"));
        else if (code === "document_storage_unavailable") setError(t("evidenceNoStorage"));
        else setError(t("evidenceFailed"));
      },
    ).finally(() => { if (!signal.aborted) setBusy(false); });
  }

  const { showMissing, missingStatus } = useMissingInput(control ? null : ["control", t("evidenceControlRequired")], isOpen);
  return (
    <FormDrawer
      isOpen={isOpen}
      title={t("addEvidence")}
      submitLabel={t("addEvidence")}
      isSubmitting={busy}
      isDirty={control?.id !== suggested?.id}
      onMissing={showMissing}
      error={error || undefined}
      onClose={onClose}
      onSubmit={submit}
    >
      <ControlPicker
        access={access}
        label={t("evidenceControl")} status={missingStatus("control")}
        isRequired
        isDisabled={busy}
        ownerId={changesAll ? undefined : access.memberId}
        value={control}
        onChange={setControl}
        unavailableReason={(id) => (isLinked(id) ? t("evidenceAlready") : undefined)}
        onAccessError={refused}
      />
    </FormDrawer>
  );
}
