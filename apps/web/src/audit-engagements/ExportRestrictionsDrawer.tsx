import { formatCount } from "../ui/format";
import { useTranslation } from "react-i18next";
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
import { reasonDescription } from "./EngagementCommandDialogs";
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
  const { t: auditT } = useTranslation("audit-engagements");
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
    ? auditT("enterTheReason")
    : codePointLength(trimmedReason) > TEXT_MAX
      ? auditT("useUpToLimitCharacters", { limit: formatCount(TEXT_MAX) })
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
        setError(auditT("exportRestrictionsCannotBeChangedAfterAnEngagementIs"));
      } else {
        setError(auditT("exportRestrictionsCouldNotBeSavedTryAgain"));
      }
    } finally {
      if (!controller.signal.aborted) setBusy(false);
    }
  }

  return (
    <FormDialog
      isOpen={isOpen}
      title={auditT("editExportRestrictions")}
      subtitle={engagement.title}
      onClose={onClose}
      onSubmit={() => void submit()}
      submitLabel={auditT("saveExportRestrictions")}
      isSubmitting={busy}
      disabledReason={disabledReason}
      error={error || undefined}
    >
      <CheckboxList
        label={auditT("restrictToRedactedCopies")}
        description={auditT("selectedRecordTypesAreServedAndExportedAsRedacted")}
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
        label={auditT("reason2")}
        labelTooltip={reasonDescription()}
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
