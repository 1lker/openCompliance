import { translate, inlineCount } from "../i18n/auditEngagements";
import { formatCount } from "../ui/format";
import { useTranslation } from "react-i18next";
import type { DateInputProps } from "@astryxdesign/core/DateInput";
import { Selector } from "@astryxdesign/core/Selector";
import { TextArea } from "@astryxdesign/core/TextArea";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useEffect, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import {
  defaultDueDateForSeverity,
  GOVERNANCE_TEXT_MAX,
  GOVERNANCE_TITLE_MAX,
  SEVERITY_LABELS,
  todayUtcDate,
} from "../internal-audits/constants";
import { createNonconformityFromEngagementFeedback } from "../internal-audits/transport";
import { GovernanceApiError, type NonconformityDetail, type Severity } from "../internal-audits/types";
import { ApiError } from "../shared/apiError";
import { codePointLength } from "../shared/decoders";
import { createRequestId } from "../shared/requestId";
import { withRequestTimeout } from "../shared/timeouts";
import { useWorkspacePeriods, type WorkspacePeriods } from "../shared/workspacePeriods";
import { DateField } from "../ui/DateField";
import { FormSection } from "../ui/forms/FormSection";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { PersonPicker } from "../ui/pickers/PersonPicker";
import { isValidIsoDate } from "./helpers";
import type { AuditFeedbackEvent } from "./types";
import { TASK_OWNER } from "../shared/ownerEligibility";

function toDateValue(value: string): DateInputProps["value"] {
  return isValidIsoDate(value) ? (value as DateInputProps["value"]) : undefined;
}

function severityOptions() {
  return (Object.keys(SEVERITY_LABELS) as Severity[]).map((value) => ({
    value,
    label: SEVERITY_LABELS[value],
  }));
}

function buildInitialValues(discoveredOn: string, selectionLabel: string, message: string | null | undefined, periods: WorkspacePeriods) {
  return {
    title: translate("exceptionNotedSelectionLabel", { selectionLabel }).slice(0, GOVERNANCE_TITLE_MAX),
    description: message ?? "",
    severity: "high" as Severity,
    dueOn: defaultDueDateForSeverity(discoveredOn, "high", periods),
  };
}

/**
 * Turns an auditor's "Exception noted" disposition on an audit engagement item into a linked
 * nonconformity and corrective action (IAN-99 Acceptance 4).
 */
export default function ExceptionToNonconformityDrawer({
  access,
  engagementId,
  engagementTitle,
  entry,
  selectionLabel,
  onCreated,
  onClose,
  onAccessChange,
}: {
  access: WorkspaceAccess;
  engagementId: string;
  engagementTitle: string;
  entry: AuditFeedbackEvent;
  selectionLabel: string;
  onCreated: (detail: NonconformityDetail) => void;
  onClose: () => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const { t: auditT } = useTranslation("audit-engagements");
  const recordedDate = entry.recordedAt.slice(0, 10);
  const discoveredOn = isValidIsoDate(recordedDate) ? recordedDate : todayUtcDate();
  const periods = useWorkspacePeriods(access);
  const [initial, setInitial] = useState(() => buildInitialValues(discoveredOn, selectionLabel, entry.message, periods));

  const [title, setTitle] = useState(initial.title);
  const [titleTouched, setTitleTouched] = useState(false);
  const [description, setDescription] = useState(initial.description);
  const [descriptionTouched, setDescriptionTouched] = useState(false);
  const [severity, setSeverity] = useState<Severity>(initial.severity);
  const [ownerMemberId, setOwnerMemberId] = useState("");
  const [ownerTouched, setOwnerTouched] = useState(false);
  const [dueOn, setDueOn] = useState(initial.dueOn);
  const [dueTouched, setDueTouched] = useState(false);
  const [dueDateRejected, setDueDateRejected] = useState(false);
  const [dueCustomized, setDueCustomized] = useState(false);
  const [dueFieldEpoch, setDueFieldEpoch] = useState(0);
  const [dueReason, setDueReason] = useState("");
  const [dueReasonTouched, setDueReasonTouched] = useState(false);
  const [correction, setCorrection] = useState("");
  const [rootCause, setRootCause] = useState("");
  const [correctiveAction, setCorrectiveAction] = useState("");
  const [submitted, setSubmitted] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const drawerKey = `${engagementId}\0${entry.id}`;
  const [lastDrawerKey, setLastDrawerKey] = useState(drawerKey);
  if (drawerKey !== lastDrawerKey) {
    const nextInitial = buildInitialValues(discoveredOn, selectionLabel, entry.message, periods);
    setLastDrawerKey(drawerKey);
    setInitial(nextInitial);
    setTitle(nextInitial.title);
    setTitleTouched(false);
    setDescription(nextInitial.description);
    setDescriptionTouched(false);
    setSeverity(nextInitial.severity);
    setOwnerMemberId("");
    setOwnerTouched(false);
    setDueOn(nextInitial.dueOn);
    setDueTouched(false);
    setDueDateRejected(false);
    setDueCustomized(false);
    setDueFieldEpoch(dueFieldEpoch + 1);
    setDueReason("");
    setDueReasonTouched(false);
    setCorrection("");
    setRootCause("");
    setCorrectiveAction("");
    setSubmitted(false);
    setBusy(false);
    setError("");
  }
  const requestIdRef = useRef(createRequestId("enc"));
  const controllerRef = useRef<AbortController | null>(null);
  const prevDrawerKeyRef = useRef(drawerKey);
  useEffect(() => {
    if (prevDrawerKeyRef.current !== drawerKey) {
      prevDrawerKeyRef.current = drawerKey;
      controllerRef.current?.abort();
      requestIdRef.current = createRequestId("enc");
    }
  }, [drawerKey]);
  useEffect(() => () => controllerRef.current?.abort(), []);

  const defaultDue = defaultDueDateForSeverity(discoveredOn, severity, periods);
  // The periods arrived after the drawer opened: the suggested date follows them until someone picks another.
  const [suggestedFrom, setSuggestedFrom] = useState(periods);
  if (suggestedFrom !== periods) {
    setSuggestedFrom(periods);
    if (!dueCustomized) setDueOn(defaultDue);
  }
  const needsDueReason = !dueDateRejected && isValidIsoDate(dueOn) && dueOn !== defaultDue;
  const [wasNeedingDueReason, setWasNeedingDueReason] = useState(needsDueReason);
  if (needsDueReason !== wasNeedingDueReason) {
    setWasNeedingDueReason(needsDueReason);
    if (needsDueReason) setDueReasonTouched(false);
  }

  function handleSeverityChange(next: Severity) {
    setSeverity(next);
    if (!dueCustomized) {
      setDueOn(defaultDueDateForSeverity(discoveredOn, next, periods));
      setDueDateRejected(false);
      setDueTouched(false);
      setDueFieldEpoch((epoch) => epoch + 1);
    }
    if (error) setError("");
  }

  const textLimitError = auditT("useUpToLimitCharacters", { limit: formatCount(GOVERNANCE_TEXT_MAX) });
  const trimmedTitle = title.trim();
  const titleError = !trimmedTitle
    ? auditT("enterATitle")
    : codePointLength(trimmedTitle) > GOVERNANCE_TITLE_MAX
      ? auditT("keepTheTitleWithinLimitCharacters", { limit: inlineCount(GOVERNANCE_TITLE_MAX) })
      : "";
  const trimmedDescription = description.trim();
  const descriptionError = !trimmedDescription
    ? auditT("describeTheNonconformity")
    : codePointLength(trimmedDescription) > GOVERNANCE_TEXT_MAX
      ? textLimitError
      : "";
  const ownerError = !ownerMemberId ? auditT("chooseAnOwner") : "";
  const dueError = dueDateRejected
    ? auditT("enterAValidDueDate")
    : !isValidIsoDate(dueOn)
      ? auditT("chooseADueDate")
      : "";
  const trimmedDueReason = dueReason.trim();
  const dueReasonError = !needsDueReason
    ? ""
    : !trimmedDueReason
      ? auditT("enterAReasonWhenOverridingTheDefaultDueDate")
      : codePointLength(trimmedDueReason) > GOVERNANCE_TEXT_MAX
        ? textLimitError
        : "";
  const correctionError = codePointLength(correction.trim()) > GOVERNANCE_TEXT_MAX ? textLimitError : "";
  const rootCauseError = codePointLength(rootCause.trim()) > GOVERNANCE_TEXT_MAX ? textLimitError : "";
  const correctiveActionError = codePointLength(correctiveAction.trim()) > GOVERNANCE_TEXT_MAX ? textLimitError : "";

  const missing = titleError
    || descriptionError
    || ownerError
    || dueError
    || dueReasonError
    || correctionError
    || rootCauseError
    || correctiveActionError
    || null;

  const isDirty = title !== initial.title
    || description !== initial.description
    || severity !== initial.severity
    || ownerMemberId !== ""
    || (dueCustomized && dueOn !== initial.dueOn)
    || dueDateRejected
    || dueReason !== ""
    || correction !== ""
    || rootCause !== ""
    || correctiveAction !== "";

  async function submit() {
    setSubmitted(true);
    if (missing || busy) return;
    const controller = new AbortController();
    controllerRef.current = controller;
    setBusy(true);
    setError("");
    try {
      const detail = await createNonconformityFromEngagementFeedback(
        access,
        engagementId,
        entry.id,
        {
          title: trimmedTitle,
          description: trimmedDescription,
          correction: correction.trim() || null,
          rootCause: rootCause.trim() || null,
          correctiveAction: correctiveAction.trim() || null,
          severity,
          ownerMemberId,
          ...(needsDueReason ? { dueOn } : {}),
          dueReason: needsDueReason ? trimmedDueReason : null,
        },
        requestIdRef.current,
        withRequestTimeout(controller.signal),
      );
      if (controller.signal.aborted) return;
      requestIdRef.current = createRequestId("enc");
      onCreated(detail);
    } catch (failure: unknown) {
      if (controller.signal.aborted) return;
      if (failure instanceof ApiError && (failure.status === 401 || failure.status === 403)) {
        onAccessChange(failure);
        return;
      }
      if (failure instanceof GovernanceApiError) {
        if (failure.code === "due_reason_required") {
          setError(auditT("enterAReasonWhenOverridingTheDefaultDueDate"));
          return;
        }
        if (failure.code === "nonconformity_already_exists") {
          setError(auditT("aNonconformityHasAlreadyBeenRaisedFromThisDisposition"));
          return;
        }
        if (failure.code === "disposition_not_exception_noted") {
          setError(auditT("onlyAnExceptionNotedDispositionCanBeConvertedInto"));
          return;
        }
      }
      setError(auditT("couldNotRaiseTheNonconformityTryAgain"));
    } finally {
      if (!controller.signal.aborted) setBusy(false);
    }
  }

  return (
    <FormDrawer
      title={auditT("raiseNonconformity")}
      subtitle={auditT("linkedToSelectionLabelInEngagementTitle", { selectionLabel, engagementTitle })}
      size="wide"
      isOpen
      onClose={onClose}
      onSubmit={() => void submit()}
      submitLabel={auditT("raiseNonconformity")}
      isSubmitting={busy}
      isDirty={isDirty}
      error={error || undefined}
    >
      <FormSection title={auditT("basics")}>
        <TextInput
          label={auditT("title")}
          value={title}
          onChange={(value) => {
            setTitle(value);
            setTitleTouched(true);
            if (error) setError("");
          }}
          onBlur={() => setTitleTouched(true)}
          status={(submitted || titleTouched) && titleError ? { type: "error", message: titleError } : undefined}
          isDisabled={busy}
        />
        <TextArea
          label={auditT("description")}
          value={description}
          onChange={(value) => {
            setDescription(value);
            setDescriptionTouched(true);
            if (error) setError("");
          }}
          onBlur={() => setDescriptionTouched(true)}
          rows={3}
          maxLength={GOVERNANCE_TEXT_MAX}
          status={(submitted || descriptionTouched) && descriptionError ? { type: "error", message: descriptionError } : undefined}
          isDisabled={busy}
        />
        <Selector
          label={auditT("severity")}
          options={severityOptions()}
          value={severity}
          onChange={(value) => {
            if (value === "critical" || value === "high" || value === "medium" || value === "low") {
              handleSeverityChange(value);
            }
          }}
          isDisabled={busy}
        />
      </FormSection>
      <FormSection title={auditT("ownershipAndSchedule")}>
        <PersonPicker
          access={access}
          role="operator" {...TASK_OWNER}
          label={auditT("owner")}
          labelTooltip={auditT("aDifferentMemberMustReviewEffectivenessBeforeThisCorrective")}
          value={ownerMemberId}
          onChange={(memberId) => {
            setOwnerMemberId(memberId);
            setOwnerTouched(true);
            if (error) setError("");
          }}
          onAuthFailure={onAccessChange}
          status={(submitted || ownerTouched) && ownerError ? { type: "error", message: ownerError } : undefined}
          isDisabled={busy}
        />
        <DateField
          key={dueFieldEpoch}
          label={auditT("dueDate")}
          labelTooltip={auditT("utc")}
          value={toDateValue(dueOn)}
          onChange={(value) => {
            setDueCustomized(true);
            setDueOn(value ?? "");
            setDueTouched(true);
            if (error) setError("");
          }}
          onBlur={() => setDueTouched(true)}
          onEntryErrorChange={(entryError) => setDueDateRejected(entryError !== null)}
          status={(submitted || dueTouched || dueDateRejected) && dueError ? { type: "error", message: dueError } : undefined}
          isDisabled={busy}
        />
        {needsDueReason && (
          <TextArea
            label={auditT("reasonForDueDateOverride")}
            value={dueReason}
            onChange={(value) => {
              setDueReason(value);
              setDueReasonTouched(true);
              if (error) setError("");
            }}
            onBlur={() => setDueReasonTouched(true)}
            rows={2}
            maxLength={GOVERNANCE_TEXT_MAX}
            status={(submitted || dueReasonTouched) && dueReasonError ? { type: "error", message: dueReasonError } : undefined}
            isDisabled={busy}
          />
        )}
      </FormSection>
      <FormSection title={auditT("correctiveAction")}>
        <TextArea
          label={auditT("immediateCorrectionContainment")}
          value={correction}
          onChange={(value) => {
            setCorrection(value);
            if (error) setError("");
          }}
          rows={2}
          maxLength={GOVERNANCE_TEXT_MAX}
          status={correctionError ? { type: "error", message: correctionError } : undefined}
          isOptional
          isDisabled={busy}
        />
        <TextArea
          label={auditT("rootCauseAnalysis")}
          value={rootCause}
          onChange={(value) => {
            setRootCause(value);
            if (error) setError("");
          }}
          rows={2}
          maxLength={GOVERNANCE_TEXT_MAX}
          status={rootCauseError ? { type: "error", message: rootCauseError } : undefined}
          isOptional
          isDisabled={busy}
        />
        <TextArea
          label={auditT("correctiveActionPlan")}
          value={correctiveAction}
          onChange={(value) => {
            setCorrectiveAction(value);
            if (error) setError("");
          }}
          rows={3}
          maxLength={GOVERNANCE_TEXT_MAX}
          status={correctiveActionError ? { type: "error", message: correctiveActionError } : undefined}
          isOptional
          isDisabled={busy}
        />
      </FormSection>
    </FormDrawer>
  );
}
