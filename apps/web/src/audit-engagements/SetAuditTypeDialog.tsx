import { translate } from "../i18n/auditEngagements";
import { formatCount } from "../ui/format";
import { useTranslation } from "react-i18next";
import { Selector } from "@astryxdesign/core/Selector";
import { TextArea } from "@astryxdesign/core/TextArea";
import { useEffect, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { isAuthError, type ApiError } from "../shared/apiError";
import { codePointLength, trimProgramText } from "../shared/decoders";
import { TEXT_MAX } from "../shared/limits";
import { withRequestTimeout } from "../shared/timeouts";
import { clearToasts } from "../ui/feedback";
import { SavedChangesNotice } from "../ui/forms/SavedChangesNotice";
import { useNewerRecord } from "../ui/forms/useNewerRecord";
import { FormDialog } from "../ui/overlay/Dialogs";
import { assuranceTypes, isAuditTypeStated, isPointInTime, noAuditType } from "./assurance";
import { reasonDescription } from "./EngagementCommandDialogs";
import { assuranceRevision, setAuditType } from "./teamTransport";
import { EngagementApiError, type AuditEngagement } from "./types";

function failureMessage(failure: unknown): string {
  if (!(failure instanceof EngagementApiError)) return translate("theAuditTypeCouldNotBeSavedTryAgain");
  switch (failure.code) {
    case "engagement_completed":
    case "engagement_revoked":
      return translate("thisEngagementIsClosedSoItsAuditTypeCannot");
    case "reason_required":
      return translate("enterTheReason");
    case "assurance_type_dates_mismatch":
      return translate("thisAuditTypeDoesNotMatchTheEngagementS");
    case "scope_entry_not_in_scope":
      return translate("aSelectedScopeEntryIsNotInScopeFor");
    case "audit_selection_limit":
      return translate("thisEngagementHasReachedItsRecordLimit");
    default:
      return failure.status === 409
        ? translate("theEngagementChangedSinceYouOpenedItCloseThis")
        : translate("theAuditTypeCouldNotBeSavedTryAgain");
  }
}

function statedType(engagement: AuditEngagement): string | undefined {
  return isAuditTypeStated(engagement.assuranceType) ? engagement.assuranceType : undefined;
}

/**
 * States the audit type of an engagement created without one. Only the types that fit its dates are offered: a
 * point-in-time type for an engagement with an as-of date, a period type for one with a period. After release the
 * change is logged with a reason, as every change during fieldwork is.
 */
export default function SetAuditTypeDialog({ access, engagement, onStale, onSaved, onCancel, onAuthFailure }: {
  access: WorkspaceAccess;
  engagement: AuditEngagement;
  /** The engagement changed, or was released, since the dialog opened: reads it again beneath the dialog. */
  onStale: () => void;
  onSaved: () => void;
  onCancel: () => void;
  onAuthFailure: (error?: ApiError) => void;
}) {
  const { t: auditT } = useTranslation("audit-engagements");
  const pointInTime = Boolean(engagement.asOfOn);
  const options = assuranceTypes()
    .filter(({ value }) => isPointInTime(value) === pointInTime)
    .map(({ value, label, description }) => ({ value, label, description }));
  const needsReason = Boolean(engagement.releasedAt);
  const [type, setType] = useState<string | undefined>(statedType(engagement));
  const [typeTouched, setTypeTouched] = useState(false);
  const [reason, setReason] = useState("");
  const [reasonTouched, setReasonTouched] = useState(false);
  const [submitted, setSubmitted] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  /** The values a save was refused over; the notice takes this message's place once the newer ones are read. */
  const [refusedOver, setRefusedOver] = useState<string>();
  /** The engagement was released meanwhile, so the server asks for a reason the dialog had no field for. */
  const [isReasonAsked, setReasonAsked] = useState(false);
  const running = useRef<AbortController | null>(null);
  useEffect(() => {
    clearToasts();
  }, []);
  useEffect(() => () => running.current?.abort(), []);
  const trimmed = trimProgramText(reason);
  const typeError = !type
    ? auditT("chooseTheAuditType2")
    : type === engagement.assuranceType
      ? auditT("chooseADifferentAuditType")
      : "";
  const reasonError = !needsReason
    ? ""
    : !trimmed
      ? auditT("enterTheReason")
      : codePointLength(trimmed) > TEXT_MAX
        ? auditT("useUpToLimitCharacters", { limit: formatCount(TEXT_MAX) })
        : "";

  const revision = assuranceRevision(engagement);
  const newer = useNewerRecord<{ type: string | undefined }>({
    record: { revision },
    valuesOf: () => ({ type: statedType(engagement) }),
    draft: { type },
    fields: [{
      key: "type", label: auditT("auditType"),
      show: (shown) => assuranceTypes().find(({ value }) => value === shown.type)?.label ?? noAuditType(),
    }],
    apply: (merged) => setType(merged.type),
    isBusy: busy,
    hasError: error !== "" || isReasonAsked,
    resend: () => void submit(),
  });
  const refusal = refusedOver === revision
    ? auditT("theEngagementChangedSinceYouOpenedItCloseThis")
    : isReasonAsked && !needsReason ? auditT("enterTheReason") : "";

  async function submit() {
    setSubmitted(true);
    if (busy || !type || typeError || reasonError) return;
    const controller = new AbortController();
    running.current = controller;
    setBusy(true);
    setError("");
    setRefusedOver(undefined);
    setReasonAsked(false);
    newer.onSave();
    try {
      await setAuditType(access, engagement, { assuranceType: type, ...(needsReason ? { reason: trimmed } : {}) },
        withRequestTimeout(controller.signal));
      if (!controller.signal.aborted) onSaved();
    } catch (failure: unknown) {
      if (controller.signal.aborted) return;
      if (isAuthError(failure)) {
        onAuthFailure(failure);
        return;
      }
      const code = failure instanceof EngagementApiError ? failure.code : undefined;
      if (code === "revision_changed") setRefusedOver(revision);
      else if (code === "reason_required" && !needsReason) setReasonAsked(true);
      else {
        setError(failureMessage(failure));
        return;
      }
      onStale();
    } finally {
      if (!controller.signal.aborted) setBusy(false);
    }
  }

  return (
    <FormDialog
      title={auditT("setAuditType")}
      subtitle={engagement.title}
      onClose={onCancel}
      onSubmit={() => void submit()}
      submitLabel={auditT("setAuditType")}
      isSubmitting={busy}
      error={error || refusal || undefined}
    >
      {newer.changes.length > 0 && <SavedChangesNotice changes={newer.changes} />}
      <Selector
        label={auditT("auditType")}
        placeholder={auditT("chooseTheAuditType")}
        options={options}
        value={type}
        onChange={(value) => {
          setType(value ?? undefined);
          setTypeTouched(true);
          if (error) setError("");
        }}
        onBlur={() => setTypeTouched(true)}
        isDisabled={busy}
        status={(submitted || typeTouched) && typeError ? { type: "error", message: typeError } : undefined}
      />
      {needsReason && (
        <TextArea
          label={auditT("reason2")}
          value={reason}
          onChange={(value) => {
            setReason(value);
            setReasonTouched(true);
            if (error) setError("");
          }}
          onBlur={() => setReasonTouched(true)}
          maxLength={TEXT_MAX}
          isDisabled={busy}
          labelTooltip={reasonDescription()}
          status={(submitted || reasonTouched) && reasonError ? { type: "error", message: reasonError } : undefined}
        />
      )}
    </FormDialog>
  );
}
