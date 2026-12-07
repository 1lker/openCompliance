import { Banner } from "@astryxdesign/core/Banner";
import type { DateInputProps } from "@astryxdesign/core/DateInput";
import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { RadioList, RadioListItem } from "@astryxdesign/core/RadioList";
import { Selector } from "@astryxdesign/core/Selector";
import { Text } from "@astryxdesign/core/Text";
import { TextArea } from "@astryxdesign/core/TextArea";
import { TextInput } from "@astryxdesign/core/TextInput";
import { VStack } from "@astryxdesign/core/VStack";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { ApiError, type WorkspaceAccess } from "../api";
import { createRequestId } from "../audit-engagements/helpers";
import { listControls } from "../controls/transport";
import { withRequestTimeout } from "../requestTimeout";
import { DateField } from "../ui/DateField";
import { DateText } from "../ui/DateText";
import { formatDate } from "../ui/format";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { Person, type PersonRecord } from "../ui/Person";
import { PersonPicker } from "../ui/pickers/PersonPicker";
import {
  defaultDueDateForSeverity,
  GOVERNANCE_TEXT_MAX,
  GOVERNANCE_TITLE_MAX,
  NONCONFORMITY_SOURCE_LABELS,
  REMEDIATION_DEFAULT_DAYS,
  SEVERITY_LABELS,
  todayUtcDate,
} from "./constants";
import { governanceKeys, useEveryGovernanceRecord } from "./queries";
import { createNonconformity, recordEffectivenessReview, reviseNonconformity } from "./transport";
import {
  GovernanceApiError,
  type EffectivenessOutcome,
  type InternalAuditDetail,
  type InternalAuditFinding,
  type NonconformityDetail,
  type NonconformitySourceKind,
  type Severity,
} from "./types";

const ISO_DATE = /^\d{4}-\d{2}-\d{2}$/;

function toDateValue(value: string): DateInputProps["value"] {
  return ISO_DATE.test(value) ? (value as DateInputProps["value"]) : undefined;
}

const SOURCE_OPTIONS = (Object.keys(NONCONFORMITY_SOURCE_LABELS) as NonconformitySourceKind[]).map((value) => ({
  value,
  label: NONCONFORMITY_SOURCE_LABELS[value],
}));

const SEVERITY_OPTIONS = (Object.keys(SEVERITY_LABELS) as Severity[]).map((value) => ({
  value,
  label: `${SEVERITY_LABELS[value]} (${REMEDIATION_DEFAULT_DAYS[value]} days default)`,
}));

const EDIT_STATUS_OPTIONS = [
  { value: "open", label: "Open" },
  { value: "action_completed", label: "Action completed (ready for effectiveness review)" },
];

export type NonconformitySeed = {
  sourceKind: NonconformitySourceKind;
  title: string;
  description: string;
  controlId?: string | null;
  internalAuditId?: string | null;
  internalAuditFindingId?: string | null;
  sourceLabel?: string;
};

export function seedFromAuditFinding(audit: InternalAuditDetail, finding: InternalAuditFinding): NonconformitySeed {
  return {
    sourceKind: "internal_audit",
    title: finding.title,
    description: finding.description,
    controlId: finding.controlId,
    internalAuditId: audit.audit.id,
    internalAuditFindingId: finding.id,
    sourceLabel: `IA-${audit.audit.id}: ${audit.audit.title}`,
  };
}

/**
 * Create or revise a nonconformity and corrective action (DESIGN.md pattern 2).
 * Uses product remediation defaults (30/30/90/180 days by severity) for due dates;
 * cannot close directly (closing requires an independent effectiveness review).
 */
export function NonconformityFormDrawer({
  access,
  existing,
  seed,
  canManageProgram = true,
  onSaved,
  onClose,
  onAccessChange,
}: {
  access: WorkspaceAccess;
  existing: NonconformityDetail | null;
  seed?: NonconformitySeed | null;
  canManageProgram?: boolean;
  onSaved: (detail: NonconformityDetail, message: string) => void;
  onClose: () => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const nc = existing?.nonconformity;
  const [initial] = useState(() => {
    const discovered = nc?.discoveredOn ?? todayUtcDate();
    const initialSev: Severity = nc?.severity ?? "medium";
    const defaultDue = nc?.defaultDueOn || defaultDueDateForSeverity(discovered, initialSev);
    return {
      sourceKind: (nc?.sourceKind ?? seed?.sourceKind ?? "internal_audit") as NonconformitySourceKind,
      title: nc?.title ?? seed?.title ?? "",
      description: nc?.description ?? seed?.description ?? "",
      severity: initialSev,
      discoveredOn: discovered,
      ownerMemberId: nc?.ownerMemberId ?? "",
      dueOn: nc?.dueOn ?? defaultDue,
      dueReason: nc?.dueReason ?? "",
      status: (nc?.status === "action_completed" ? "action_completed" : "open") as "open" | "action_completed",
      controlId: nc?.controlId ?? seed?.controlId ?? "",
      correction: nc?.correction ?? "",
      rootCause: nc?.rootCause ?? "",
      correctiveAction: nc?.correctiveAction ?? "",
    };
  });

  const [sourceKind, setSourceKind] = useState<NonconformitySourceKind>(initial.sourceKind);
  const [title, setTitle] = useState(initial.title);
  const [description, setDescription] = useState(initial.description);
  const [severity, setSeverity] = useState<Severity>(initial.severity);
  const [discoveredOn, setDiscoveredOn] = useState(initial.discoveredOn);
  const [ownerMemberId, setOwnerMemberId] = useState(initial.ownerMemberId);
  const [dueOn, setDueOn] = useState(initial.dueOn);
  const [dueCustomized, setDueCustomized] = useState(Boolean(nc && nc.dueReason));
  const [dueReason, setDueReason] = useState(initial.dueReason);
  const [status, setStatus] = useState<"open" | "action_completed">(initial.status);
  const [controlId, setControlId] = useState(initial.controlId);
  const [correction, setCorrection] = useState(initial.correction);
  const [rootCause, setRootCause] = useState(initial.rootCause);
  const [correctiveAction, setCorrectiveAction] = useState(initial.correctiveAction);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const requestIdRef = useRef(createRequestId("nc"));
  const controllerRef = useRef<AbortController | null>(null);
  useEffect(() => () => controllerRef.current?.abort(), []);

  const readControls = useCallback(
    (before: string | null, signal: AbortSignal) =>
      listControls(access, before, signal).then((page) => ({ items: page.controls, nextBefore: page.nextBefore })),
    [access],
  );
  const controlsQuery = useEveryGovernanceRecord(
    governanceKeys.selectorControls(access),
    readControls,
    onAccessChange,
    canManageProgram,
  );

  const computedDefaultDue = existing && nc?.defaultDueOn
    ? nc.defaultDueOn
    : defaultDueDateForSeverity(discoveredOn, severity);
  const needsDueReason = ISO_DATE.test(dueOn) && dueOn !== computedDefaultDue;

  function handleSeverityChange(next: Severity) {
    setSeverity(next);
    if (!existing && !dueCustomized) {
      setDueOn(defaultDueDateForSeverity(discoveredOn, next));
    }
  }

  function handleDiscoveredChange(next: string) {
    setDiscoveredOn(next);
    if (!existing && !dueCustomized && ISO_DATE.test(next)) {
      setDueOn(defaultDueDateForSeverity(next, severity));
    }
  }

  const knownPeople = useMemo<PersonRecord[]>(
    () => (nc?.owner ? [nc.owner] : []),
    [nc?.owner],
  );

  const controlOptions = useMemo(() => {
    const map = new Map<string, { value: string; label: string }>();
    map.set("", { value: "", label: "No linked control" });
    if (nc?.controlId && nc.controlTitle) {
      map.set(nc.controlId, { value: nc.controlId, label: nc.controlTitle });
    }
    for (const control of controlsQuery.items) {
      map.set(control.id, { value: control.id, label: control.title });
    }
    return [...map.values()];
  }, [controlsQuery.items, nc?.controlId, nc?.controlTitle]);

  const titleTooLong = title.trim().length > GOVERNANCE_TITLE_MAX;
  const missing = (() => {
    if (!title.trim()) return "Enter a title.";
    if (titleTooLong) return `Keep the title within ${GOVERNANCE_TITLE_MAX} characters.`;
    if (!description.trim()) return "Describe the nonconformity.";
    if (!ownerMemberId) return "Choose an owner.";
    if (!ISO_DATE.test(dueOn)) return "Choose a due date.";
    if (canManageProgram && needsDueReason && !dueReason.trim()) {
      return "Enter a reason for overriding the default due date.";
    }
    return null;
  })();

  const isDirty = sourceKind !== initial.sourceKind
    || title !== initial.title
    || description !== initial.description
    || severity !== initial.severity
    || discoveredOn !== initial.discoveredOn
    || ownerMemberId !== initial.ownerMemberId
    || dueOn !== initial.dueOn
    || dueReason !== initial.dueReason
    || status !== initial.status
    || controlId !== initial.controlId
    || correction !== initial.correction
    || rootCause !== initial.rootCause
    || correctiveAction !== initial.correctiveAction;

  async function submit() {
    if (missing || busy) return;
    const controller = new AbortController();
    controllerRef.current = controller;
    setBusy(true);
    setError("");
    const signal = withRequestTimeout(controller.signal);
    const resolvedDueReason = needsDueReason ? dueReason.trim() || null : null;
    try {
      const saved = existing && nc
        ? await reviseNonconformity(
            access,
            nc.id,
            {
              expectedRevision: nc.revision,
              title: title.trim(),
              description: description.trim(),
              correction: correction.trim() || null,
              rootCause: rootCause.trim() || null,
              correctiveAction: correctiveAction.trim() || null,
              ownerMemberId: canManageProgram ? ownerMemberId : nc.ownerMemberId,
              dueOn: canManageProgram ? dueOn : nc.dueOn,
              dueReason: canManageProgram ? resolvedDueReason : (nc.dueReason ?? null),
              controlId: canManageProgram ? (controlId || null) : (nc.controlId ?? null),
              status,
            },
            requestIdRef.current,
            signal,
          )
        : await createNonconformity(
            access,
            {
              sourceKind,
              title: title.trim(),
              description: description.trim(),
              correction: correction.trim() || null,
              rootCause: rootCause.trim() || null,
              correctiveAction: correctiveAction.trim() || null,
              severity,
              ownerMemberId,
              discoveredOn,
              ...(needsDueReason ? { dueOn } : {}),
              dueReason: resolvedDueReason,
              controlId: controlId || null,
              ...(seed?.internalAuditId ? { internalAuditId: seed.internalAuditId } : {}),
              ...(seed?.internalAuditFindingId ? { internalAuditFindingId: seed.internalAuditFindingId } : {}),
            },
            requestIdRef.current,
            signal,
          );
      if (controller.signal.aborted) return;
      requestIdRef.current = createRequestId("nc");
      onSaved(saved, existing ? "Corrective action updated." : "Nonconformity recorded.");
    } catch (failure: unknown) {
      if (controller.signal.aborted) return;
      if (failure instanceof ApiError && (failure.status === 401 || failure.status === 403)) {
        onAccessChange(failure);
        return;
      }
      if (failure instanceof GovernanceApiError) {
        if (failure.code === "due_reason_required") {
          setError("Enter a reason for overriding the default due date.");
          return;
        }
        if (failure.code === "stale_revision") {
          setError("This corrective action changed since you opened it. Close this panel and refresh.");
          return;
        }
        if (failure.code === "effectiveness_review_required") {
          setError("Closing a corrective action requires an independent effectiveness review.");
          return;
        }
      }
      setError("Could not save the nonconformity. Try again.");
    } finally {
      if (!controller.signal.aborted) setBusy(false);
    }
  }

  return (
    <FormDrawer
      title={existing ? "Edit nonconformity and corrective action" : "Record nonconformity"}
      subtitle={existing && nc
        ? `Saves revision ${nc.revision + 1} of NC-${nc.id}`
        : seed?.sourceLabel
          ? `Linked to ${seed.sourceLabel}`
          : "Record the nonconformity, immediate containment, root cause, and corrective action."}
      size="wide"
      isOpen
      onClose={onClose}
      onSubmit={() => void submit()}
      submitLabel={existing ? "Save revision" : "Record nonconformity"}
      isSubmitting={busy}
      isDirty={isDirty}
      disabledReason={missing ?? undefined}
      error={error || undefined}
    >
      {!existing && (
        <Selector
          label="Source"
          options={SOURCE_OPTIONS}
          value={sourceKind}
          onChange={(value) => {
            if (
              value === "internal_audit"
              || value === "external_audit"
              || value === "incident"
              || value === "failed_check"
              || value === "review"
            ) {
              setSourceKind(value);
            }
          }}
          isDisabled={busy || Boolean(seed?.internalAuditId)}
          width="100%"
        />
      )}
      <TextInput
        label="Title"
        value={title}
        onChange={setTitle}
        status={titleTooLong ? { type: "error", message: `Keep the title within ${GOVERNANCE_TITLE_MAX} characters.` } : undefined}
        isDisabled={busy}
        width="100%"
      />
      <TextArea
        label="Nonconformity description"
        value={description}
        onChange={setDescription}
        rows={3}
        maxLength={GOVERNANCE_TEXT_MAX}
        isDisabled={busy}
      />
      {existing ? (
        <Selector
          label="Status"
          description="Closing requires a separate effectiveness review by someone other than the owner."
          options={EDIT_STATUS_OPTIONS}
          value={status}
          onChange={(value) => {
            if (value === "open" || value === "action_completed") setStatus(value);
          }}
          isDisabled={busy}
          width="100%"
        />
      ) : (
        <>
          <Selector
            label="Severity"
            description={`Sets the default due date (${REMEDIATION_DEFAULT_DAYS[severity]} days from discovery: ${formatDate(computedDefaultDue)}).`}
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
          <DateField
            label="Discovered on (UTC)"
            value={toDateValue(discoveredOn)}
            onChange={(value) => handleDiscoveredChange(value ?? "")}
            isDisabled={busy}
            width="100%"
          />
        </>
      )}
      {canManageProgram ? (
        <>
          <PersonPicker
            access={access}
            role="operator"
            label="Owner"
            description="Responsible for carrying out the corrective action. A different person must verify effectiveness."
            value={ownerMemberId}
            onChange={setOwnerMemberId}
            knownPeople={knownPeople}
            onAuthFailure={onAccessChange}
            isRequired
            isDisabled={busy}
          />
          <DateField
            label="Due date (UTC)"
            description={`Default for ${SEVERITY_LABELS[severity].toLowerCase()} severity is ${formatDate(computedDefaultDue)}.`}
            value={toDateValue(dueOn)}
            onChange={(value) => {
              setDueCustomized(true);
              setDueOn(value ?? "");
            }}
            isDisabled={busy}
            width="100%"
          />
          {(needsDueReason || dueReason.trim() !== "") && (
            <TextArea
              label="Reason for due date override"
              value={dueReason}
              onChange={setDueReason}
              rows={2}
              maxLength={GOVERNANCE_TEXT_MAX}
              isOptional={!needsDueReason}
              isDisabled={busy}
            />
          )}
          <Selector
            label="Related control"
            options={controlOptions}
            value={controlId}
            onChange={(value) => setControlId(value ?? "")}
            isOptional
            isDisabled={busy}
            width="100%"
          />
        </>
      ) : nc ? (
        <MetadataList orientation="horizontal" columns="multi" label={{ position: "top" }}>
          <MetadataListItem label="Owner">
            <Person person={nc.owner} inline />
          </MetadataListItem>
          <MetadataListItem label="Due date">
            <DateText value={nc.dueOn} />
          </MetadataListItem>
          {nc.controlId && (
            <MetadataListItem label="Related control">
              <Text>{nc.controlTitle ?? `Control ${nc.controlId}`}</Text>
            </MetadataListItem>
          )}
        </MetadataList>
      ) : null}
      <TextArea
        label="Immediate correction (containment)"
        description="Action taken to contain or fix the immediate symptom."
        value={correction}
        onChange={setCorrection}
        rows={2}
        maxLength={GOVERNANCE_TEXT_MAX}
        isOptional
        isDisabled={busy}
      />
      <TextArea
        label="Root cause analysis"
        description="Why the nonconformity happened, not just the symptom."
        value={rootCause}
        onChange={setRootCause}
        rows={3}
        maxLength={GOVERNANCE_TEXT_MAX}
        isOptional
        isDisabled={busy}
      />
      <TextArea
        label="Corrective action plan"
        description="Permanent action to prevent recurrence. Required before closing as effective."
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

/**
 * Records an effectiveness review on a corrective action (Acc 3).
 * Refuses same-person review when signed-in member is the current owner, backed by server 409 enforcement.
 */
export function EffectivenessReviewDrawer({
  access,
  detail,
  onSaved,
  onClose,
  onAccessChange,
}: {
  access: WorkspaceAccess;
  detail: NonconformityDetail;
  onSaved: (updated: NonconformityDetail, message: string) => void;
  onClose: () => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const nc = detail.nonconformity;
  const isSameAsOwner = access.memberId === nc.ownerMemberId;
  const initialReviewedOnRef = useRef(todayUtcDate());
  const [reviewedOn, setReviewedOn] = useState(initialReviewedOnRef.current);
  const [outcome, setOutcome] = useState<EffectivenessOutcome>("effective");
  const [notes, setNotes] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const requestIdRef = useRef(createRequestId("eff"));
  const controllerRef = useRef<AbortController | null>(null);
  useEffect(() => () => controllerRef.current?.abort(), []);

  const missingCorrectiveAction = outcome === "effective" && !(nc.correctiveAction ?? "").trim();
  const missing = isSameAsOwner
    ? "Someone other than the corrective action owner must record the effectiveness review."
    : !ISO_DATE.test(reviewedOn)
      ? "Choose the review date."
      : missingCorrectiveAction
        ? "Record a corrective action plan on this nonconformity before closing it as effective."
        : !notes.trim()
          ? "Describe the evidence verified during this effectiveness review."
          : null;

  const isDirty = reviewedOn !== initialReviewedOnRef.current
    || outcome !== "effective"
    || notes !== "";

  async function submit() {
    if (missing || busy) return;
    const controller = new AbortController();
    controllerRef.current = controller;
    setBusy(true);
    setError("");
    try {
      const updated = await recordEffectivenessReview(
        access,
        nc.id,
        { reviewedOn, outcome, notes: notes.trim() },
        requestIdRef.current,
        withRequestTimeout(controller.signal),
      );
      if (controller.signal.aborted) return;
      requestIdRef.current = createRequestId("eff");
      onSaved(
        updated,
        outcome === "effective"
          ? "Effectiveness verified and corrective action closed."
          : "Effectiveness review recorded; corrective action stays open.",
      );
    } catch (failure: unknown) {
      if (controller.signal.aborted) return;
      if (failure instanceof ApiError && (failure.status === 401 || failure.status === 403)) {
        onAccessChange(failure);
        return;
      }
      if (failure instanceof GovernanceApiError) {
        if (failure.code === "same_person_effectiveness_review") {
          setError("You own this corrective action. Another member must record its effectiveness review.");
          return;
        }
        if (failure.code === "corrective_action_required") {
          setError("Record a corrective action plan before marking this nonconformity effective and closed.");
          return;
        }
        if (failure.code === "nonconformity_already_closed") {
          setError("This corrective action is already closed.");
          return;
        }
      }
      setError("Could not record the effectiveness review. Try again.");
    } finally {
      if (!controller.signal.aborted) setBusy(false);
    }
  }

  return (
    <FormDrawer
      title="Record effectiveness review"
      subtitle={`Records revision ${nc.revision + 1} of NC-${nc.id} · ${nc.title}`}
      isOpen
      onClose={onClose}
      onSubmit={() => void submit()}
      submitLabel={outcome === "effective" ? "Verify and close" : "Record review"}
      isSubmitting={busy}
      isDirty={isDirty}
      disabledReason={missing ?? undefined}
      error={error || undefined}
    >
      {isSameAsOwner && (
        <Banner
          status="warning"
          role="alert"
          title="Independent reviewer required"
          description="You are the current owner of this corrective action. Someone other than the owner must review effectiveness before it can be closed."
        />
      )}
      <DateField
        label="Reviewed on (UTC)"
        value={toDateValue(reviewedOn)}
        onChange={(value) => setReviewedOn(value ?? "")}
        isDisabled={busy || isSameAsOwner}
        width="100%"
      />
      <RadioList
        label="Outcome"
        value={outcome}
        onChange={(value) => {
          if (value === "effective" || value === "not_effective") setOutcome(value);
        }}
        isDisabled={busy || isSameAsOwner}
        isRequired
      >
        <RadioListItem label="Effective — close corrective action" value="effective" />
        <RadioListItem label="Not effective — keep open" value="not_effective" />
      </RadioList>
      <TextArea
        label="Effectiveness review notes"
        description="State the objective evidence examined to verify whether the corrective action prevented recurrence."
        value={notes}
        onChange={setNotes}
        rows={4}
        maxLength={GOVERNANCE_TEXT_MAX}
        isDisabled={busy || isSameAsOwner}
      />
      <VStack gap={1}>
        <Text type="supporting" color="secondary">
          Records a new corrective action revision (revision {nc.revision + 1}) with your name and review date.
        </Text>
      </VStack>
    </FormDrawer>
  );
}
