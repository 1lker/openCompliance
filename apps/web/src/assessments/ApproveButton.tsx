import { Button } from "@astryxdesign/core/Button";
import { useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import type { WorkspaceAccess } from "../api";
import { ApiError } from "../shared/apiError";
import { createRequestId } from "../shared/requestId";
import { useActionToast } from "../ui/feedback";
import { ConfirmDialog } from "../ui/overlay/Dialogs";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { type Approval, useApproveAssessment, useReloadApprovals } from "./queries";

/** Why a version can no longer be approved, by the server's code. Any other conflict is a newer version. */
const REFUSAL_KEYS: Record<string, string> = {
  dpia_not_required: "approval.notRequired",
  dpia_override_requires_reason_and_approver: "processing.errors.dpia_override_requires_reason_and_approver",
  dpia_screening_changed: "approval.screeningChanged",
  vendor_ended: "approval.vendorEnded",
};

function refusalKey(failure: unknown): string | null {
  if (!(failure instanceof ApiError)) return null;
  const known = failure.code ? REFUSAL_KEYS[failure.code] : undefined;
  return known ?? (failure.status === 409 || failure.status === 422 ? "approval.changed" : null);
}

/**
 * Approves what waits for the signed-in member. Nobody else can approve it, so a screen shows this only to the
 * approver the version names. `decision` is what they approve, in words.
 */
export function ApproveButton({ access, approval, decision, variant = "primary", onApproved }: {
  access: WorkspaceAccess;
  approval: Approval;
  decision: string;
  variant?: "primary" | "secondary";
  onApproved?: (id: string) => void;
}) {
  const { t } = useTranslation("privacy");
  const [isConfirming, setConfirming] = useState(false);
  const [error, setError] = useState("");
  const requestId = useRef("");
  const isOutdated = useRef(false);
  const approve = useApproveAssessment(access);
  const reload = useReloadApprovals(access);
  const toast = useActionToast();

  async function confirm() {
    requestId.current ||= createRequestId("approval");
    setError("");
    try {
      const id = await approve.mutateAsync({ ...approval, requestId: requestId.current });
      setConfirming(false);
      toast.done(t("approval.approved"));
      onApproved?.(id);
    } catch (failure) {
      const refusal = refusalKey(failure);
      isOutdated.current = refusal !== null;
      setError(t(refusal ?? "approval.failed"));
    }
  }

  function close() {
    setConfirming(false);
    // The page still offers what the server refused; it is read again once the reason has been read.
    if (isOutdated.current) void reload(approval.kind);
    isOutdated.current = false;
  }

  return (
    <>
      <Button
        variant={variant}
        label={t("approval.approve")}
        onClick={() => { setError(""); setConfirming(true); }}
      />
      <OverlayPresence value={isConfirming}>
        <ConfirmDialog
          onClose={close}
          title={t("approval.confirmTitle")}
          description={t("approval.confirmHint", { decision })}
          actionLabel={t("approval.approve")}
          actionVariant="primary"
          isBusy={approve.isPending}
          error={error || undefined}
          onConfirm={() => void confirm()}
        />
      </OverlayPresence>
    </>
  );
}
