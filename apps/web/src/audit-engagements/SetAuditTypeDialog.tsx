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
import { FormDialog } from "../ui/overlay/Dialogs";
import { assuranceTypes, isPointInTime } from "./assurance";
import { reasonDescription } from "./EngagementCommandDialogs";
import { setAuditType } from "./teamTransport";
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

/**
 * States the audit type of an engagement created without one. Only the types that fit its dates are offered: a
 * point-in-time type for an engagement with an as-of date, a period type for one with a period. After release the
 * change is logged with a reason, as every change during fieldwork is.
 */
export default function SetAuditTypeDialog({ access, engagement: current, onStale, onSaved, onCancel, onAuthFailure }: {
  access: WorkspaceAccess;
  engagement: AuditEngagement;
  /** The engagement changed since the dialog opened: reads it again beneath the dialog. */
  onStale: () => void;
  onSaved: () => void;
  onCancel: () => void;
  onAuthFailure: (error?: ApiError) => void;
}) {
  const { t: auditT } = useTranslation("audit-engagements");
  // The page reads the engagement again while the dialog is open; the change stays on what the dialog was opened with.
  const [engagement] = useState(current);
  const pointInTime = Boolean(engagement.asOfOn);
  const options = assuranceTypes()
    .filter(({ value }) => isPointInTime(value) === pointInTime)
    .map(({ value, label, description }) => ({ value, label, description }));
  const needsReason = Boolean(engagement.releasedAt);
  const [type, setType] = useState<string>();
  const [typeTouched, setTypeTouched] = useState(false);
  const [reason, setReason] = useState("");
  const [reasonTouched, setReasonTouched] = useState(false);
  const [submitted, setSubmitted] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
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

  async function submit() {
    setSubmitted(true);
    if (busy || !type || typeError || reasonError) return;
    const controller = new AbortController();
    running.current = controller;
    setBusy(true);
    setError("");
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
      setError(failureMessage(failure));
      if (failure instanceof EngagementApiError && failure.code === "revision_changed") onStale();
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
      error={error || undefined}
    >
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
