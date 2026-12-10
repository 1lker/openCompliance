import { CheckboxList, CheckboxListItem } from "@astryxdesign/core/CheckboxList";
import { TextArea } from "@astryxdesign/core/TextArea";
import { useEffect, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { isAuthError, type ApiError } from "../shared/apiError";
import { codePointLength } from "../shared/decoders";
import { TEXT_MAX } from "../shared/limits";
import { withRequestTimeout } from "../shared/timeouts";
import { clearToasts } from "../ui/feedback";
import { FormDialog } from "../ui/overlay/Dialogs";
import { REASON_DESCRIPTION } from "./EngagementCommandDialogs";
import { restrictedExportClassLabel } from "./helpers";
import { updateAuditEngagementExportRestrictions } from "./transport";
import { EngagementApiError, type AuditEngagement, type RestrictedExportClass } from "./types";

const EXPORT_CLASSES: readonly RestrictedExportClass[] = ["document_versions", "check_receipts"];

/**
 * Single-fact engagement `MoreMenu` dialog (`DESIGN.md` §1.6 / Pattern 2, matching sibling
 * `SetAuditTypeDialog` and `EngagementCommandDialogs`) for editing `restrictedExportClasses`.
 */
export function ExportRestrictionsDialog({
  isOpen,
  access,
  engagement,
  onClose,
  onSaved,
  onAuthFailure,
}: {
  isOpen: boolean;
  access: WorkspaceAccess;
  engagement: AuditEngagement;
  onClose: () => void;
  onSaved: (restrictedExportClasses: RestrictedExportClass[]) => void;
  onAuthFailure: (error?: ApiError) => void;
}) {
  const [classes, setClasses] = useState<RestrictedExportClass[]>(engagement.restrictedExportClasses ?? []);
  const [reason, setReason] = useState("");
  const [reasonTouched, setReasonTouched] = useState(false);
  const [submitted, setSubmitted] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const controllerRef = useRef<AbortController | null>(null);

  const openKey = isOpen ? engagement.id : null;
  const [lastOpenKey, setLastOpenKey] = useState(openKey);
  if (openKey !== lastOpenKey) {
    setLastOpenKey(openKey);
    if (openKey !== null) {
      setClasses(engagement.restrictedExportClasses ?? []);
      setReason("");
      setReasonTouched(false);
      setSubmitted(false);
      setError("");
    }
  }

  useEffect(() => {
    if (isOpen) clearToasts();
  }, [isOpen]);

  useEffect(() => () => controllerRef.current?.abort(), []);

  const trimmedReason = reason.trim();
  const reasonError = !trimmedReason
    ? "Enter the reason."
    : codePointLength(trimmedReason) > TEXT_MAX
      ? `Use up to ${TEXT_MAX.toLocaleString("en")} characters.`
      : "";
  const disabledReason = reasonError || undefined;

  async function submit() {
    setSubmitted(true);
    if (busy || reasonError) return;
    controllerRef.current?.abort();
    const controller = new AbortController();
    controllerRef.current = controller;
    setBusy(true);
    setError("");
    try {
      const response = await updateAuditEngagementExportRestrictions(
        engagement.id,
        { workspaceId: access.workspaceId, memberId: access.memberId },
        classes,
        trimmedReason,
        withRequestTimeout(controller.signal),
      );
      if (controller.signal.aborted) return;
      onSaved(response.restrictedExportClasses);
    } catch (failure: unknown) {
      if (controller.signal.aborted) return;
      if (isAuthError(failure)) {
        onAuthFailure(failure);
        return;
      }
      if (failure instanceof EngagementApiError && failure.code === "engagement_closed") {
        setError("Export restrictions cannot be changed after an engagement is completed or revoked.");
      } else {
        setError("Export restrictions could not be saved. Try again.");
      }
    } finally {
      if (!controller.signal.aborted) setBusy(false);
    }
  }

  return (
    <FormDialog
      isOpen={isOpen}
      title="Edit export restrictions"
      subtitle={engagement.title}
      onClose={onClose}
      onSubmit={() => void submit()}
      submitLabel="Save export restrictions"
      isSubmitting={busy}
      disabledReason={disabledReason}
      error={error || undefined}
    >
      <CheckboxList
        label="Restrict to redacted derivatives"
        description="Selected record types are served and exported as redacted derivatives only. Unredacted originals are refused for reviewers."
        value={classes}
        onChange={(values) => {
          setClasses(values as RestrictedExportClass[]);
          if (error) setError("");
        }}
        isDisabled={busy}
      >
        {EXPORT_CLASSES.map((item) => (
          <CheckboxListItem key={item} value={item} label={restrictedExportClassLabel(item)} />
        ))}
      </CheckboxList>

      <TextArea
        label="Reason"
        description={REASON_DESCRIPTION}
        value={reason}
        onChange={(value) => {
          setReason(value);
          setReasonTouched(true);
          if (error) setError("");
        }}
        onBlur={() => setReasonTouched(true)}
        rows={3}
        maxLength={TEXT_MAX}
        status={(submitted || reasonTouched) && reasonError ? { type: "error", message: reasonError } : undefined}
        isDisabled={busy}
      />
    </FormDialog>
  );
}
