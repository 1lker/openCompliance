import { useTranslation } from "react-i18next";
import { formatInlineCount, formatInlineDate, translate } from "../i18n/policiesRisksChecks";
import { RadioList, RadioListItem } from "@astryxdesign/core/RadioList";
import { TextArea } from "@astryxdesign/core/TextArea";
import { useEffect, useRef, useState } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import type { Control } from "../controls/transport";
import { clearFieldProblem, fieldStatus, hasFieldProblems, useServerError, type FieldProblems } from "../ui/feedback";
import { toDateValue } from "../ui/DateField";
import { DateTimeField, emptyDateTimeDraft, parseUtcDateTime, type UtcDateTimeDraft } from "../ui/DateTimeField";
import { formatNumber } from "../i18n";
import { FormSection } from "../ui/forms/FormSection";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { PersonPicker } from "../ui/pickers/PersonPicker";
import CompensatingControlPicker from "./CompensatingControlPicker";
import RiskPicker, { type RiskChoice } from "./RiskPicker";
import {
  exceptionReasonCodes, exceptionReasons, isExceptionReasonCode, normalizeReason, parseUtcExpiry,
  type ExceptionDraft, type ExceptionReasonCode,
} from "./transport";
import { TEXT_MAX } from "../shared/limits";

type ProposalField = "owner" | "reasonCode" | "rationale" | "expiryDate" | "expiryTime";

/** Moves focus to the first invalid control inside the form (stepping into a radiogroup when needed). */
function focusFirstInvalid(form: HTMLFormElement | null) {
  const target = form?.querySelector<HTMLElement>('[aria-invalid="true"]');
  if (!target) return;
  if (target.matches("input, textarea, select, button, [tabindex]")) {
    target.focus();
  } else {
    (target.querySelector<HTMLElement>("input:checked, input, textarea, select, button") ?? target).focus();
  }
}

/** What to choose when an expiry is past the server's limit of `months`. */
export function beyondMaximumText(months: number | null) {
  return months
    ? translate("exceptions.chooseExpiry", { count: months, value: formatInlineCount(months) })
    : translate("exceptions.earlierExpiry");
}

/** Proposes an exception on the check, or a renewal of an earlier one. */
export default function ExceptionForm({
  access, checkTitle, renewsExceptionId, latestExpiresAt, maximumMonths, busy, error, expiryError = "", onOwnerAccessError, save, cancel,
}: {
  access: WorkspaceAccess;
  checkTitle?: string;
  /** Set when the form proposes a renewal of this decided or expired exception. */
  renewsExceptionId?: string;
  /** Latest expiry the server accepts for a proposal made now. */
  latestExpiresAt?: string | null;
  /** The maximum exception length in months that `latestExpiresAt` comes from. */
  maximumMonths?: number | null;
  busy: boolean;
  error: string;
  /** The server's refusal of the expiry: it shows under the expiry field, which takes focus. */
  expiryError?: string;
  onOwnerAccessError: (failure?: ApiError) => void;
  save: (draft: ExceptionDraft) => void;
  cancel: () => void;
}) {
  const { t } = useTranslation("policies-risks-checks");
  const rationaleError = t("exceptions.invalidRationale", { limit: formatNumber(TEXT_MAX) });
  const [ownerMemberId, setOwner] = useState("");
  const [members, setMembers] = useState<ReadonlySet<string>>(() => new Set());
  const [expiry, setExpiry] = useState<UtcDateTimeDraft>(emptyDateTimeDraft);
  const [control, setControl] = useState<Control>();
  const [risk, setRisk] = useState<RiskChoice>();
  const [reasonCode, setReasonCode] = useState<ExceptionReasonCode>();
  const [reason, setReason] = useState("");
  const [problems, setProblems] = useState<FieldProblems<ProposalField>>({});
  const [focusInvalid, setFocusInvalid] = useState(0);
  const serverError = useServerError(error, problems);
  const form = useRef<HTMLFormElement>(null);
  useEffect(() => {
    if (focusInvalid) focusFirstInvalid(form.current);
  }, [focusInvalid]);
  useEffect(() => {
    if (!expiryError) return;
    setProblems((current) => ({ ...current, expiryDate: expiryError }));
    setFocusInvalid((count) => count + 1);
  }, [expiryError]);
  // The picker works in UTC minutes; the server's limit is rounded down to the minute.
  const latest = latestExpiresAt ? new Date(latestExpiresAt).toISOString().slice(0, 16) : undefined;
  const isDirty = ownerMemberId !== "" || reasonCode !== undefined || reason !== "" || expiry.date !== "" || expiry.time !== ""
    || control !== undefined || risk !== undefined;

  function clear(field: ProposalField) {
    setProblems((current) => clearFieldProblem(current, field));
  }

  /** Checks every field at once, so one submit shows each missing answer under its field. */
  function submit() {
    if (busy) return;
    const rationale = normalizeReason(reason);
    const entered = parseUtcDateTime(expiry, t("exceptions.expiry"), true);
    const typed = `${expiry.date.trim()}T${expiry.time.trim()}`;
    const expiresAt = entered.kind === "valid" ? parseUtcExpiry(typed) : undefined;
    const next: FieldProblems<ProposalField> = {};
    if (!members.has(ownerMemberId)) next.owner = t("exceptions.chooseOwner");
    if (!reasonCode) next.reasonCode = t("exceptions.chooseReason");
    if (!rationale) next.rationale = rationaleError;
    if (entered.kind === "invalid" && entered.part === "time") next.expiryTime = t("exceptions.invalidTime");
    else if (!expiresAt) next.expiryDate = !expiry.date.trim() && !expiry.time.trim()
      ? t("exceptions.missingDate") : t("exceptions.invalidDate");
    else if (latest && typed > latest) next.expiryDate = beyondMaximumText(maximumMonths ?? null);
    setProblems(next);
    if (hasFieldProblems(next) || !reasonCode || !rationale || !expiresAt) {
      setFocusInvalid((count) => count + 1);
      return;
    }
    serverError.submitted();
    save({ kind: "proposal", proposal: {
      ownerMemberId, reasonCode, reason: rationale, expiresAt,
      ...(control && { compensatingControl: { controlId: control.id, controlRevision: control.revision, controlTitle: control.title } }),
      ...(risk && { riskId: risk.id }),
      ...(renewsExceptionId && { renewsExceptionId }),
    } });
  }

  return (
    <FormDrawer
      title={renewsExceptionId ? t("exceptions.renew") : t("exceptions.propose")}
      subtitle={checkTitle}
      size="wide"
      submitLabel={renewsExceptionId ? t("exceptions.renew") : t("exceptions.propose")}
      isSubmitting={busy}
      isDirty={isDirty}
      error={serverError.shown}
      onFormChange={serverError.edited}
      formRef={form}
      onSubmit={submit}
      onClose={cancel}
    >
      <FormSection title={t("risks.basics")} description={renewsExceptionId ? t("exceptions.renewHint") : t("exceptions.acceptHint")}>
      <PersonPicker access={access} role="operator" label={t("exceptions.exceptionOwner")} value={ownerMemberId}
        onChange={(value) => { setOwner(value); clear("owner"); }}
        onReturnedIdsChange={setMembers} onAuthFailure={onOwnerAccessError} isDisabled={busy}
        status={fieldStatus(problems, "owner")} />
      <DateTimeField label={t("exceptions.expiry")} dateLabel={t("exceptions.expiryDate")} timeLabel={t("exceptions.expiryTime")}
        value={expiry} isDisabled={busy}
        max={latest ? toDateValue(latest.slice(0, 10)) : undefined}
        onChange={(next) => {
          // One refusal covers the whole expiry, so a change to the date or the time takes it back.
          if (next.date !== expiry.date || next.time !== expiry.time) {
            setProblems((current) => clearFieldProblem(current, "expiryDate", "expiryTime"));
          }
          setExpiry(next);
        }}
        error={problems.expiryDate ? { part: "date", message: problems.expiryDate }
          : problems.expiryTime ? { part: "time", message: problems.expiryTime } : null}
        description={latestExpiresAt
          ? maximumMonths
            ? t("exceptions.expiryLimit", {
                count: maximumMonths, value: formatInlineCount(maximumMonths), date: formatInlineDate(latestExpiresAt, true),
              })
            : t("exceptions.until", { date: formatInlineDate(latestExpiresAt, true) })
          : undefined} />
      </FormSection>
      <FormSection title={t("exceptions.justification")}>
      <RadioList label={t("exceptions.reason")} value={reasonCode ?? ""} isDisabled={busy}
        status={fieldStatus(problems, "reasonCode")}
        onChange={(value) => {
          if (isExceptionReasonCode(value)) {
            setReasonCode(value);
            clear("reasonCode");
          }
        }}>
        {exceptionReasonCodes.map((code) => (
          <RadioListItem key={code} value={code} label={exceptionReasons[code].shortLabel}
            description={exceptionReasons[code].summary} align="first-line" />
        ))}
      </RadioList>
      <TextArea label={t("exceptions.proposalRationale")} value={reason}
        onChange={(value) => { setReason(value); clear("rationale"); }}
        onBlur={() => {
          if (reason !== "" && !normalizeReason(reason)) {
            setProblems((current) => (current.rationale ? current : { ...current, rationale: rationaleError }));
          }
        }}
        rows={3} isDisabled={busy} status={fieldStatus(problems, "rationale")} />
      </FormSection>
      <FormSection title={t("exceptions.links")}>
      <CompensatingControlPicker access={access} pinned={control} disabled={busy}
        onPin={setControl} onRemove={() => setControl(undefined)} onAccessError={onOwnerAccessError} />
      <RiskPicker access={access} value={risk} disabled={busy} onChange={setRisk} onAccessError={onOwnerAccessError} />
      </FormSection>
    </FormDrawer>
  );
}
