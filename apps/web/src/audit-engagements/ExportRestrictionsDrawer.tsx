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
import { SavedChangesNotice } from "../ui/forms/SavedChangesNotice";
import { useNewerRecord } from "../ui/forms/useNewerRecord";
import { FormDialog } from "../ui/overlay/Dialogs";
import { reasonDescription } from "./EngagementCommandDialogs";
import { restrictedExportClassLabel } from "./helpers";
import { updateAuditEngagementExportRestrictions } from "./transport";
import { EngagementApiError, type AuditEngagement, type RestrictedExportClass } from "./types";

const EXPORT_CLASSES: readonly RestrictedExportClass[] = ["document_versions", "check_receipts"];

type RestrictionForm = Record<RestrictedExportClass, boolean>;

/** Each record type apart, so that a merge keeps a colleague's restriction beside ours. */
function restrictionForm(classes: readonly RestrictedExportClass[]): RestrictionForm {
  return { document_versions: classes.includes("document_versions"), check_receipts: classes.includes("check_receipts") };
}

/** The restrictions in one order, whatever order they were ticked or stored in. */
function restrictedClasses(classes: readonly RestrictedExportClass[] | undefined): RestrictedExportClass[] {
  return EXPORT_CLASSES.filter((item) => classes?.includes(item));
}

/**
 * Single-fact engagement `MoreMenu` dialog (`DESIGN.md` §1.6 / Pattern 2, matching sibling
 * `SetAuditTypeDialog` and `EngagementCommandDialogs`) for editing `restrictedExportClasses`.
 */
export function ExportRestrictionsDialog({
  access,
  engagement,
  onStale,
  onClose,
  onSaved,
  onAuthFailure,
}: {
  access: WorkspaceAccess;
  engagement: AuditEngagement;
  /** The restrictions changed since the dialog opened: reads the engagement again beneath it. */
  onStale: () => void;
  onClose: () => void;
  onSaved: (restrictedExportClasses: RestrictedExportClass[]) => void;
  onAuthFailure: (error?: ApiError) => void;
}) {
  const { t: auditT } = useTranslation("audit-engagements");
  const [classes, setClasses] = useState<RestrictedExportClass[]>(() => restrictedClasses(engagement.restrictedExportClasses));
  const [reason, setReason] = useState("");
  const [reasonTouched, setReasonTouched] = useState(false);
  const [submitted, setSubmitted] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  /** The restrictions a save was refused over; the notice takes this message's place once the newer ones are read. */
  const [refusedOver, setRefusedOver] = useState<string>();
  const controllerRef = useRef<AbortController | null>(null);

  useEffect(() => {
    clearToasts();
  }, []);

  useEffect(() => () => controllerRef.current?.abort(), []);

  const trimmedReason = reason.trim();
  const reasonError = !trimmedReason
    ? auditT("enterTheReason")
    : codePointLength(trimmedReason) > TEXT_MAX
      ? auditT("useUpToLimitCharacters", { limit: formatCount(TEXT_MAX) })
      : "";

  const saved = restrictedClasses(engagement.restrictedExportClasses);
  const revision = saved.join(" ");
  const newer = useNewerRecord<RestrictionForm>({
    record: { revision },
    valuesOf: () => restrictionForm(saved),
    draft: restrictionForm(classes),
    fields: EXPORT_CLASSES.map((item) => ({
      key: item,
      label: `${auditT("restrictToRedactedCopies")} · ${restrictedExportClassLabel(item)}`,
      show: (shown) => auditT(shown[item] ? "yes" : "no"),
    })),
    apply: (merged) => setClasses(EXPORT_CLASSES.filter((item) => merged[item])),
    isBusy: busy,
    hasError: error !== "",
    resend: () => void submit(),
  });

  async function submit() {
    setSubmitted(true);
    if (busy || reasonError) return;
    controllerRef.current?.abort();
    const controller = new AbortController();
    controllerRef.current = controller;
    setBusy(true);
    setError("");
    setRefusedOver(undefined);
    newer.onSave();
    try {
      const response = await updateAuditEngagementExportRestrictions(
        engagement.id,
        { workspaceId: access.workspaceId, memberId: access.memberId },
        saved,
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
      if (failure instanceof EngagementApiError && failure.code === "revision_changed") {
        setRefusedOver(revision);
        onStale();
      } else if (failure instanceof EngagementApiError && failure.code === "engagement_closed") {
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
      title={auditT("editExportRestrictions")}
      subtitle={engagement.title}
      onClose={onClose}
      onSubmit={() => void submit()}
      submitLabel={auditT("saveExportRestrictions")}
      isSubmitting={busy}
      error={error || (refusedOver === revision ? auditT("theEngagementChangedSinceYouOpenedItCloseThis") : undefined)}
    >
      {newer.changes.length > 0 && <SavedChangesNotice changes={newer.changes} />}
      <CheckboxList
        label={auditT("restrictToRedactedCopies")}
        description={auditT("selectedRecordTypesAreServedAndExportedAsRedacted")}
        value={classes}
        onChange={(values) => {
          setClasses(restrictedClasses(values as RestrictedExportClass[]));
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
