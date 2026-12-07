import type { DateInputProps } from "@astryxdesign/core/DateInput";
import { Selector } from "@astryxdesign/core/Selector";
import { TextArea } from "@astryxdesign/core/TextArea";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useEffect, useRef, useState } from "react";
import { ApiError, type WorkspaceAccess } from "../api";
import {
  defaultDueDateForSeverity,
  GOVERNANCE_TEXT_MAX,
  GOVERNANCE_TITLE_MAX,
  REMEDIATION_DEFAULT_DAYS,
  SEVERITY_LABELS,
  todayUtcDate,
} from "../internal-audits/constants";
import { createNonconformityFromEngagementFeedback } from "../internal-audits/transport";
import { GovernanceApiError, type NonconformityDetail, type Severity } from "../internal-audits/types";
import { withRequestTimeout } from "../requestTimeout";
import { DateField } from "../ui/DateField";
import { formatDate } from "../ui/format";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { PersonPicker } from "../ui/pickers/PersonPicker";
import { createRequestId } from "./helpers";
import type { AuditFeedbackEvent } from "./types";

const ISO_DATE = /^\d{4}-\d{2}-\d{2}$/;

function toDateValue(value: string): DateInputProps["value"] {
  return ISO_DATE.test(value) ? (value as DateInputProps["value"]) : undefined;
}

const SEVERITY_OPTIONS = (Object.keys(SEVERITY_LABELS) as Severity[]).map((value) => ({
  value,
  label: `${SEVERITY_LABELS[value]} (${REMEDIATION_DEFAULT_DAYS[value]} days default)`,
}));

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
  const recordedDate = entry.recordedAt.slice(0, 10);
  const discoveredOn = ISO_DATE.test(recordedDate) ? recordedDate : todayUtcDate();
  const initialRef = useRef({
    title: `Exception noted: ${selectionLabel}`.slice(0, GOVERNANCE_TITLE_MAX),
    description: entry.message ?? "",
    severity: "high" as Severity,
    dueOn: defaultDueDateForSeverity(discoveredOn, "high"),
  });
  const initial = initialRef.current;

  const [title, setTitle] = useState(initial.title);
  const [description, setDescription] = useState(initial.description);
  const [severity, setSeverity] = useState<Severity>(initial.severity);
  const [ownerMemberId, setOwnerMemberId] = useState("");
  const [dueOn, setDueOn] = useState(initial.dueOn);
  const [dueCustomized, setDueCustomized] = useState(false);
  const [dueReason, setDueReason] = useState("");
  const [correction, setCorrection] = useState("");
  const [rootCause, setRootCause] = useState("");
  const [correctiveAction, setCorrectiveAction] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const requestIdRef = useRef(createRequestId("enc"));
  const controllerRef = useRef<AbortController | null>(null);
  useEffect(() => () => controllerRef.current?.abort(), []);

  const defaultDue = defaultDueDateForSeverity(discoveredOn, severity);
  const needsDueReason = ISO_DATE.test(dueOn) && dueOn !== defaultDue;

  function handleSeverityChange(next: Severity) {
    setSeverity(next);
    if (!dueCustomized) {
      setDueOn(defaultDueDateForSeverity(discoveredOn, next));
    }
  }

  const titleTooLong = title.trim().length > GOVERNANCE_TITLE_MAX;
  const missing = !title.trim()
    ? "Enter a title."
    : titleTooLong
      ? `Keep the title within ${GOVERNANCE_TITLE_MAX} characters.`
      : !description.trim()
        ? "Describe the nonconformity."
        : !ownerMemberId
          ? "Choose an owner."
          : !ISO_DATE.test(dueOn)
            ? "Choose a due date."
            : needsDueReason && !dueReason.trim()
              ? "Enter a reason when overriding the default due date."
              : null;

  const isDirty = title !== initial.title
    || description !== initial.description
    || severity !== initial.severity
    || ownerMemberId !== ""
    || dueOn !== initial.dueOn
    || dueReason !== ""
    || correction !== ""
    || rootCause !== ""
    || correctiveAction !== "";

  async function submit() {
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
          title: title.trim(),
          description: description.trim(),
          correction: correction.trim() || null,
          rootCause: rootCause.trim() || null,
          correctiveAction: correctiveAction.trim() || null,
          severity,
          ownerMemberId,
          ...(needsDueReason ? { dueOn } : {}),
          dueReason: needsDueReason ? dueReason.trim() : null,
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
          setError("Enter a reason when overriding the default due date.");
          return;
        }
        if (failure.code === "nonconformity_already_exists") {
          setError("A nonconformity has already been raised from this disposition.");
          return;
        }
        if (failure.code === "disposition_not_exception_noted") {
          setError("Only an exception noted disposition can be converted into a nonconformity.");
          return;
        }
      }
      setError("Could not raise the nonconformity. Try again.");
    } finally {
      if (!controller.signal.aborted) setBusy(false);
    }
  }

  return (
    <FormDrawer
      title="Raise nonconformity"
      subtitle={`Linked to ${selectionLabel} in ${engagementTitle}`}
      size="wide"
      isOpen
      onClose={onClose}
      onSubmit={() => void submit()}
      submitLabel="Raise nonconformity"
      isSubmitting={busy}
      isDirty={isDirty}
      disabledReason={missing ?? undefined}
      error={error || undefined}
    >
      <TextInput
        label="Title"
        value={title}
        onChange={setTitle}
        status={titleTooLong ? { type: "error", message: `Keep the title within ${GOVERNANCE_TITLE_MAX} characters.` } : undefined}
        isDisabled={busy}
        width="100%"
      />
      <TextArea
        label="Description"
        description="Pre-filled from the auditor's exception rationale."
        value={description}
        onChange={setDescription}
        rows={3}
        maxLength={GOVERNANCE_TEXT_MAX}
        isDisabled={busy}
      />
      <Selector
        label="Severity"
        description={`Default due date is ${formatDate(defaultDue)} (${REMEDIATION_DEFAULT_DAYS[severity]} days).`}
        options={SEVERITY_OPTIONS}
        value={severity}
        onChange={(value) => {
          if (value === "critical" || value === "high" || value === "medium" || value === "low") {
            handleSeverityChange(value);
          }
        }}
        isDisabled={busy}
        width="100%"
      />
      <PersonPicker
        access={access}
        role="operator"
        label="Owner"
        description="A different member must review effectiveness before this corrective action can close."
        value={ownerMemberId}
        onChange={setOwnerMemberId}
        onAuthFailure={onAccessChange}
        isRequired
        isDisabled={busy}
      />
      <DateField
        label="Due date (UTC)"
        description={`Default for ${SEVERITY_LABELS[severity].toLowerCase()} severity is ${formatDate(defaultDue)}.`}
        value={toDateValue(dueOn)}
        onChange={(value) => {
          setDueCustomized(true);
          setDueOn(value ?? "");
        }}
        isDisabled={busy}
        width="100%"
      />
      {needsDueReason && (
        <TextArea
          label="Reason for due date override"
          value={dueReason}
          onChange={setDueReason}
          rows={2}
          maxLength={GOVERNANCE_TEXT_MAX}
          isDisabled={busy}
        />
      )}
      <TextArea
        label="Immediate correction (containment)"
        value={correction}
        onChange={setCorrection}
        rows={2}
        maxLength={GOVERNANCE_TEXT_MAX}
        isOptional
        isDisabled={busy}
      />
      <TextArea
        label="Root cause analysis"
        value={rootCause}
        onChange={setRootCause}
        rows={2}
        maxLength={GOVERNANCE_TEXT_MAX}
        isOptional
        isDisabled={busy}
      />
      <TextArea
        label="Corrective action plan"
        value={correctiveAction}
        onChange={setCorrectiveAction}
        rows={3}
        maxLength={GOVERNANCE_TEXT_MAX}
        isOptional
        isDisabled={busy}
      />
    </FormDrawer>
  );
}
