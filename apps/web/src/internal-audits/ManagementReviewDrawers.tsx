import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import type { DateInputProps } from "@astryxdesign/core/DateInput";
import { Divider } from "@astryxdesign/core/Divider";
import { Grid } from "@astryxdesign/core/Grid";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { MultiSelector } from "@astryxdesign/core/MultiSelector";
import { Selector } from "@astryxdesign/core/Selector";
import { Text } from "@astryxdesign/core/Text";
import { TextArea } from "@astryxdesign/core/TextArea";
import { TextInput } from "@astryxdesign/core/TextInput";
import { VStack } from "@astryxdesign/core/VStack";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { ApiError, type WorkspaceAccess } from "../api";
import { createRequestId } from "../audit-engagements/helpers";
import { useIsNarrow } from "../my-work/useIsNarrow";
import { withRequestTimeout } from "../requestTimeout";
import { DateField } from "../ui/DateField";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { PersonPicker } from "../ui/pickers/PersonPicker";
import {
  DECISION_CATEGORY_LABELS,
  GOVERNANCE_MAX_SELECTIONS,
  GOVERNANCE_TEXT_MAX,
  GOVERNANCE_TITLE_MAX,
  MANAGEMENT_REVIEW_INPUTS,
  REVIEW_INPUT_STATUS_LABELS,
  SUGGESTED_ATTENDEE_ROLES,
  todayUtcDate,
} from "./constants";
import { governanceKeys, useEveryGovernanceRecord } from "./queries";
import {
  addManagementReviewAction,
  createManagementReview,
  listInternalAudits,
  listNonconformities,
  reviseManagementReview,
} from "./transport";
import {
  GovernanceApiError,
  type ManagementReviewAttendee,
  type ManagementReviewDecision,
  type ManagementReviewDecisionCategory,
  type ManagementReviewDetail,
  type ManagementReviewInputItem,
  type ManagementReviewInputKey,
  type ManagementReviewInputStatus,
  type SaveManagementReviewInput,
} from "./types";

const ISO_DATE = /^\d{4}-\d{2}-\d{2}$/;

function toDateValue(value: string): DateInputProps["value"] {
  return ISO_DATE.test(value) ? (value as DateInputProps["value"]) : undefined;
}

const INPUT_STATUS_OPTIONS = (Object.keys(REVIEW_INPUT_STATUS_LABELS) as ManagementReviewInputStatus[]).map(
  (value) => ({ value, label: REVIEW_INPUT_STATUS_LABELS[value] }),
);

const DECISION_CATEGORY_OPTIONS = (
  Object.keys(DECISION_CATEGORY_LABELS) as ManagementReviewDecisionCategory[]
).map((value) => ({ value, label: DECISION_CATEGORY_LABELS[value] }));

function initialInputs(existing: ManagementReviewDetail | null): ManagementReviewInputItem[] {
  const byKey = new Map(existing?.review.inputs.map((item) => [item.key, item]) ?? []);
  return MANAGEMENT_REVIEW_INPUTS.map((canonical) => {
    const found = byKey.get(canonical.key);
    return {
      key: canonical.key,
      status: found?.status ?? "pending",
      summary: found?.summary ?? "",
      notApplicableReason: found?.notApplicableReason ?? "",
    };
  });
}

function initialAttendees(existing: ManagementReviewDetail | null): ManagementReviewAttendee[] {
  if (existing && existing.review.attendees.length > 0) {
    return existing.review.attendees.map((attendee) => ({ ...attendee }));
  }
  return [{ name: "", roleTitle: SUGGESTED_ATTENDEE_ROLES[0] ?? "Executive sponsor" }];
}

function serializeReviewSnapshot(snapshot: {
  title: string;
  reviewDate: string;
  summary: string;
  attendees: readonly ManagementReviewAttendee[];
  inputs: readonly ManagementReviewInputItem[];
  decisions: readonly ManagementReviewDecision[];
  internalAuditIds: readonly string[];
  nonconformityIds: readonly string[];
}): string {
  return JSON.stringify({
    title: snapshot.title,
    reviewDate: snapshot.reviewDate,
    summary: snapshot.summary,
    attendees: snapshot.attendees.map((entry) => ({
      memberId: entry.memberId ?? null,
      name: entry.name,
      roleTitle: entry.roleTitle,
    })),
    inputs: snapshot.inputs.map((item) => ({
      key: item.key,
      status: item.status,
      summary: item.summary ?? "",
      notApplicableReason: item.notApplicableReason ?? "",
    })),
    decisions: snapshot.decisions.map((item) => ({
      category: item.category,
      summary: item.summary,
    })),
    internalAuditIds: [...snapshot.internalAuditIds].sort(),
    nonconformityIds: [...snapshot.nonconformityIds].sort(),
  });
}

/**
 * Create or revise a management review draft (DESIGN.md pattern 2).
 * Captures meeting date, attendees, all 8 ISO/IEC 27001 clause 9.3.2 agenda inputs,
 * linked internal audits & nonconformities, and clause 9.3.3 decisions.
 */
export function ManagementReviewFormDrawer({
  access,
  existing,
  onSaved,
  onClose,
  onAccessChange,
}: {
  access: WorkspaceAccess;
  existing: ManagementReviewDetail | null;
  onSaved: (detail: ManagementReviewDetail, message: string) => void;
  onClose: () => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const narrow = useIsNarrow();
  const initialReview = existing?.review;
  const initialStateRef = useRef({
    title: initialReview?.title ?? "",
    reviewDate: initialReview?.reviewDate ?? todayUtcDate(),
    summary: initialReview?.summary ?? "",
    attendees: initialAttendees(existing),
    inputs: initialInputs(existing),
    decisions: existing?.review.decisions.length ? existing.review.decisions.map((d) => ({ ...d })) : [],
    internalAuditIds: existing?.linkedAudits.map((audit) => audit.id) ?? [],
    nonconformityIds: existing?.linkedNonconformities.map((nc) => nc.id) ?? [],
  });
  const initialSerializedRef = useRef(serializeReviewSnapshot(initialStateRef.current));

  const [title, setTitle] = useState(initialStateRef.current.title);
  const [reviewDate, setReviewDate] = useState(initialStateRef.current.reviewDate);
  const [summary, setSummary] = useState(initialStateRef.current.summary);
  const [attendees, setAttendees] = useState<ManagementReviewAttendee[]>(initialStateRef.current.attendees);
  const [inputs, setInputs] = useState<ManagementReviewInputItem[]>(initialStateRef.current.inputs);
  const [decisions, setDecisions] = useState<ManagementReviewDecision[]>(initialStateRef.current.decisions);
  const [internalAuditIds, setInternalAuditIds] = useState<string[]>(initialStateRef.current.internalAuditIds);
  const [nonconformityIds, setNonconformityIds] = useState<string[]>(initialStateRef.current.nonconformityIds);

  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const requestIdRef = useRef(createRequestId("mrev"));
  const controllerRef = useRef<AbortController | null>(null);
  useEffect(() => () => controllerRef.current?.abort(), []);

  const readAudits = useCallback(
    (before: string | null, signal: AbortSignal) =>
      listInternalAudits(access, { before }, signal).then((page) => ({ items: page.audits, nextBefore: page.nextBefore })),
    [access],
  );
  const readNonconformities = useCallback(
    (before: string | null, signal: AbortSignal) =>
      listNonconformities(access, { before }, signal).then((page) => ({
        items: page.nonconformities,
        nextBefore: page.nextBefore,
      })),
    [access],
  );
  const auditsQuery = useEveryGovernanceRecord(
    governanceKeys.selectorAudits(access),
    readAudits,
    onAccessChange,
  );
  const nonconformitiesQuery = useEveryGovernanceRecord(
    governanceKeys.selectorNonconformities(access),
    readNonconformities,
    onAccessChange,
  );
  const loadingLinks = auditsQuery.status === "loading" || nonconformitiesQuery.status === "loading";

  const auditOptions = useMemo(() => {
    const map = new Map<string, { value: string; label: string }>();
    for (const audit of existing?.linkedAudits ?? []) {
      map.set(audit.id, { value: audit.id, label: `IA-${audit.id} · ${audit.title}` });
    }
    for (const audit of auditsQuery.items) {
      map.set(audit.id, { value: audit.id, label: `IA-${audit.id} · ${audit.title}` });
    }
    return [...map.values()];
  }, [auditsQuery.items, existing?.linkedAudits]);

  const nonconformityOptions = useMemo(() => {
    const map = new Map<string, { value: string; label: string }>();
    for (const nc of existing?.linkedNonconformities ?? []) {
      map.set(nc.id, { value: nc.id, label: `NC-${nc.id} · ${nc.title}` });
    }
    for (const nc of nonconformitiesQuery.items) {
      map.set(nc.id, { value: nc.id, label: `NC-${nc.id} · ${nc.title}` });
    }
    return [...map.values()];
  }, [existing?.linkedNonconformities, nonconformitiesQuery.items]);

  function updateAttendee(index: number, patch: Partial<ManagementReviewAttendee>) {
    setAttendees((prev) => prev.map((row, idx) => (idx === index ? { ...row, ...patch } : row)));
  }

  function updateInput(key: ManagementReviewInputKey, patch: Partial<ManagementReviewInputItem>) {
    setInputs((prev) => prev.map((row) => (row.key === key ? { ...row, ...patch } : row)));
  }

  function updateDecision(index: number, patch: Partial<ManagementReviewDecision>) {
    setDecisions((prev) => prev.map((row, idx) => (idx === index ? { ...row, ...patch } : row)));
  }

  const validAttendees = attendees
    .map((entry) => ({
      ...(entry.memberId ? { memberId: entry.memberId } : {}),
      name: entry.name.trim(),
      roleTitle: entry.roleTitle.trim(),
    }))
    .filter((entry) => entry.name.length > 0);

  const titleTooLong = title.trim().length > GOVERNANCE_TITLE_MAX;
  const attendeesTooMany = attendees.length > GOVERNANCE_MAX_SELECTIONS;
  const decisionsTooMany = decisions.length > GOVERNANCE_MAX_SELECTIONS;
  const linkedAuditsError = internalAuditIds.length > GOVERNANCE_MAX_SELECTIONS
    ? `Select ${GOVERNANCE_MAX_SELECTIONS} or fewer internal audits.`
    : null;
  const linkedNonconformitiesError = nonconformityIds.length > GOVERNANCE_MAX_SELECTIONS
    ? `Select ${GOVERNANCE_MAX_SELECTIONS} or fewer corrective actions.`
    : null;

  const missing = (() => {
    if (!title.trim()) return "Enter a management review title.";
    if (titleTooLong) return `Keep the title within ${GOVERNANCE_TITLE_MAX} characters.`;
    if (!ISO_DATE.test(reviewDate)) return "Choose the meeting date.";
    if (attendeesTooMany) return `Record ${GOVERNANCE_MAX_SELECTIONS} or fewer attendees.`;
    for (const entry of attendees) {
      if (entry.name.trim().length > GOVERNANCE_TITLE_MAX) {
        return `Keep each attendee name within ${GOVERNANCE_TITLE_MAX} characters.`;
      }
      if (entry.roleTitle.trim().length > GOVERNANCE_TITLE_MAX) {
        return `Keep each attendee role within ${GOVERNANCE_TITLE_MAX} characters.`;
      }
    }
    for (const entry of validAttendees) {
      if (!entry.roleTitle) return `Enter a role title for ${entry.name}.`;
    }
    for (const item of inputs) {
      if (item.status === "addressed" && !(item.summary ?? "").trim()) {
        return "Addressed inputs require a summary.";
      }
      if (item.status === "not_applicable" && !(item.notApplicableReason ?? "").trim()) {
        return "Inputs marked not applicable require a reason.";
      }
    }
    if (linkedAuditsError) return linkedAuditsError;
    if (linkedNonconformitiesError) return linkedNonconformitiesError;
    if (decisionsTooMany) return `Record ${GOVERNANCE_MAX_SELECTIONS} or fewer decisions.`;
    for (const decision of decisions) {
      if (!decision.summary.trim()) return "Enter a summary for each recorded decision, or remove empty rows.";
    }
    return null;
  })();

  const isDirty = serializeReviewSnapshot({
    title,
    reviewDate,
    summary,
    attendees,
    inputs,
    decisions,
    internalAuditIds,
    nonconformityIds,
  }) !== initialSerializedRef.current;

  async function submit() {
    if (missing || busy) return;
    const controller = new AbortController();
    controllerRef.current = controller;
    setBusy(true);
    setError("");
    const input: SaveManagementReviewInput = {
      title: title.trim(),
      reviewDate,
      attendees: validAttendees,
      inputs: inputs.map((item) => ({
        key: item.key,
        status: item.status,
        ...(item.status === "addressed" ? { summary: (item.summary ?? "").trim() } : {}),
        ...(item.status === "not_applicable" ? { notApplicableReason: (item.notApplicableReason ?? "").trim() } : {}),
      })),
      decisions: decisions.map((decision) => ({
        category: decision.category,
        summary: decision.summary.trim(),
      })),
      summary: summary.trim() || null,
      internalAuditIds,
      nonconformityIds,
    };
    try {
      const signal = withRequestTimeout(controller.signal);
      const saved = existing
        ? await reviseManagementReview(access, existing.review.id, existing.review.revision, input, requestIdRef.current, signal)
        : await createManagementReview(access, input, requestIdRef.current, signal);
      if (controller.signal.aborted) return;
      requestIdRef.current = createRequestId("mrev");
      onSaved(saved, existing ? "Management review draft saved." : "Management review created.");
    } catch (failure: unknown) {
      if (controller.signal.aborted) return;
      if (failure instanceof ApiError && (failure.status === 401 || failure.status === 403)) {
        onAccessChange(failure);
        return;
      }
      if (failure instanceof GovernanceApiError) {
        if (failure.code === "stale_revision") {
          setError("This management review changed since you opened it. Close this panel and refresh.");
          return;
        }
        if (failure.code === "management_review_completed") {
          setError("This management review is already completed and cannot be edited.");
          return;
        }
      }
      setError("Could not save the management review. Try again.");
    } finally {
      if (!controller.signal.aborted) setBusy(false);
    }
  }

  return (
    <FormDrawer
      title={existing ? "Edit management review" : "New management review"}
      subtitle={existing
        ? `Saves draft revision ${existing.review.revision + 1} of ${existing.review.title}`
        : "Record meeting attendees, all 8 required clause 9.3.2 inputs, linked records, and decisions."}
      size="wide"
      isOpen
      onClose={onClose}
      onSubmit={() => void submit()}
      submitLabel={existing ? "Save draft" : "Create review"}
      isSubmitting={busy}
      isDirty={isDirty}
      disabledReason={missing ?? undefined}
      error={error || undefined}
    >
      <TextInput
        label="Review title"
        value={title}
        onChange={setTitle}
        status={titleTooLong ? { type: "error", message: `Keep the title within ${GOVERNANCE_TITLE_MAX} characters.` } : undefined}
        isDisabled={busy}
        width="100%"
      />
      <DateField
        label="Meeting date (UTC)"
        value={toDateValue(reviewDate)}
        onChange={(value) => setReviewDate(value ?? "")}
        isDisabled={busy}
        width="100%"
      />
      <TextArea
        label="Meeting summary"
        value={summary}
        onChange={setSummary}
        rows={3}
        maxLength={GOVERNANCE_TEXT_MAX}
        isOptional
        isDisabled={busy}
      />

      <Divider />
      <VStack gap={3}>
        <HStack gap={2} justify="between" vAlign="center" wrap="wrap">
          <Heading level={3} accessibilityLevel={2}>Attendees</Heading>
          <Button
            label="Add attendee"
            variant="secondary"
            size="sm"
            isDisabled={busy}
            onClick={() => setAttendees((prev) => [...prev, { name: "", roleTitle: "" }])}
          />
        </HStack>
        <Text type="supporting" color="secondary">
          Suggested roles: {SUGGESTED_ATTENDEE_ROLES.join(" · ")}.
        </Text>
        {attendeesTooMany && (
          <Banner
            status="error"
            role="alert"
            title={`Record ${GOVERNANCE_MAX_SELECTIONS} or fewer attendees.`}
          />
        )}
        {attendees.map((attendee, index) => {
          const nameTooLong = attendee.name.trim().length > GOVERNANCE_TITLE_MAX;
          const roleTooLong = attendee.roleTitle.trim().length > GOVERNANCE_TITLE_MAX;
          return (
            <VStack key={index} gap={2}>
              <Grid columns={narrow ? 1 : 2} gap={2}>
                <TextInput
                  label={`Attendee ${index + 1} name`}
                  value={attendee.name}
                  onChange={(name) => updateAttendee(index, { name })}
                  status={nameTooLong
                    ? { type: "error", message: `Keep each attendee name within ${GOVERNANCE_TITLE_MAX} characters.` }
                    : undefined}
                  isOptional
                  isDisabled={busy}
                  width="100%"
                />
                <TextInput
                  label={`Attendee ${index + 1} role`}
                  value={attendee.roleTitle}
                  onChange={(roleTitle) => updateAttendee(index, { roleTitle })}
                  status={roleTooLong
                    ? { type: "error", message: `Keep each attendee role within ${GOVERNANCE_TITLE_MAX} characters.` }
                    : undefined}
                  isOptional
                  isDisabled={busy}
                  width="100%"
                />
              </Grid>
              {attendees.length > 1 && (
                <HStack justify="end">
                  <Button
                    label="Remove"
                    variant="ghost"
                    size="sm"
                    isDisabled={busy}
                    onClick={() => setAttendees((prev) => prev.filter((_, idx) => idx !== index))}
                  />
                </HStack>
              )}
            </VStack>
          );
        })}
      </VStack>

      <Divider />
      <VStack gap={3}>
        <Heading level={3} accessibilityLevel={2}>Required inputs checklist (8 items)</Heading>
        <Text type="supporting" color="secondary">
          Every input must be addressed with a summary, or marked not applicable with a reason, before this review can be marked complete.
        </Text>
        {MANAGEMENT_REVIEW_INPUTS.map((canonical) => {
          const current = inputs.find((item) => item.key === canonical.key) ?? {
            key: canonical.key,
            status: "pending" as const,
            summary: "",
            notApplicableReason: "",
          };
          return (
            <VStack key={canonical.key} gap={2}>
              <Text type="label">{canonical.order}. {canonical.topic}</Text>
              <Text type="supporting" color="secondary">{canonical.guidance}</Text>
              <Selector
                label={`Status for ${canonical.topic}`}
                isLabelHidden
                options={INPUT_STATUS_OPTIONS}
                value={current.status}
                onChange={(value) => {
                  if (value === "pending" || value === "addressed" || value === "not_applicable") {
                    updateInput(canonical.key, { status: value });
                  }
                }}
                isDisabled={busy}
                width="100%"
              />
              {current.status === "addressed" && (
                <TextArea
                  label={`Summary for ${canonical.topic}`}
                  value={current.summary ?? ""}
                  onChange={(value) => updateInput(canonical.key, { summary: value })}
                  rows={2}
                  maxLength={GOVERNANCE_TEXT_MAX}
                  isDisabled={busy}
                />
              )}
              {current.status === "not_applicable" && (
                <TextArea
                  label={`Reason not applicable for ${canonical.topic}`}
                  value={current.notApplicableReason ?? ""}
                  onChange={(value) => updateInput(canonical.key, { notApplicableReason: value })}
                  rows={2}
                  maxLength={GOVERNANCE_TEXT_MAX}
                  isDisabled={busy}
                />
              )}
              <Divider />
            </VStack>
          );
        })}
      </VStack>

      <VStack gap={3}>
        <Heading level={3} accessibilityLevel={2}>Linked audits and corrective actions</Heading>
        <MultiSelector
          label="Internal audits reviewed"
          placeholder={loadingLinks ? "Loading internal audits" : "Choose internal audits"}
          options={auditOptions}
          value={internalAuditIds}
          onChange={setInternalAuditIds}
          status={linkedAuditsError ? { type: "error", message: linkedAuditsError } : undefined}
          isOptional
          isLoading={loadingLinks}
          isDisabled={busy}
          width="100%"
        />
        <MultiSelector
          label="Nonconformities and corrective actions reviewed"
          placeholder={loadingLinks ? "Loading corrective actions" : "Choose corrective actions"}
          options={nonconformityOptions}
          value={nonconformityIds}
          onChange={setNonconformityIds}
          status={linkedNonconformitiesError ? { type: "error", message: linkedNonconformitiesError } : undefined}
          isOptional
          isLoading={loadingLinks}
          isDisabled={busy}
          width="100%"
        />
      </VStack>

      <Divider />
      <VStack gap={3}>
        <HStack gap={2} justify="between" vAlign="center" wrap="wrap">
          <Heading level={3} accessibilityLevel={2}>Decisions and outputs</Heading>
          <Button
            label="Add decision"
            variant="secondary"
            size="sm"
            isDisabled={busy}
            onClick={() => setDecisions((prev) => [...prev, { category: "continual_improvement", summary: "" }])}
          />
        </HStack>
        <Text type="supporting" color="secondary">
          Record continual improvement decisions, changes to scope, policies or SoA, and resource allocations. Follow-up actions with owners and due dates can be added on the review page.
        </Text>
        {decisionsTooMany && (
          <Banner
            status="error"
            role="alert"
            title={`Record ${GOVERNANCE_MAX_SELECTIONS} or fewer decisions.`}
          />
        )}
        {decisions.map((decision, index) => (
          <VStack key={index} gap={2}>
            <Selector
              label={`Decision ${index + 1} category`}
              options={DECISION_CATEGORY_OPTIONS}
              value={decision.category}
              onChange={(value) => {
                if (
                  value === "continual_improvement"
                  || value === "isms_changes"
                  || value === "resource_allocation"
                  || value === "general"
                ) {
                  updateDecision(index, { category: value });
                }
              }}
              isDisabled={busy}
              width="100%"
            />
            <TextArea
              label={`Decision ${index + 1} summary`}
              value={decision.summary}
              onChange={(value) => updateDecision(index, { summary: value })}
              rows={2}
              maxLength={GOVERNANCE_TEXT_MAX}
              isDisabled={busy}
            />
            <HStack justify="end">
              <Button
                label="Remove decision"
                variant="ghost"
                size="sm"
                isDisabled={busy}
                onClick={() => setDecisions((prev) => prev.filter((_, idx) => idx !== index))}
              />
            </HStack>
          </VStack>
        ))}
      </VStack>
    </FormDrawer>
  );
}

/** Adds an assigned action item with owner and due date to a management review. */
export function AddReviewActionDrawer({
  access,
  review,
  onSaved,
  onClose,
  onAccessChange,
}: {
  access: WorkspaceAccess;
  review: ManagementReviewDetail;
  onSaved: (updated: ManagementReviewDetail) => void;
  onClose: () => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const initialDueOnRef = useRef(todayUtcDate());
  const [title, setTitle] = useState("");
  const [description, setDescription] = useState("");
  const [ownerMemberId, setOwnerMemberId] = useState("");
  const [dueOn, setDueOn] = useState(initialDueOnRef.current);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const requestIdRef = useRef(createRequestId("mact"));
  const controllerRef = useRef<AbortController | null>(null);
  useEffect(() => () => controllerRef.current?.abort(), []);

  const titleTooLong = title.trim().length > GOVERNANCE_TITLE_MAX;
  const missing = !title.trim()
    ? "Enter an action title."
    : titleTooLong
      ? `Keep the action title within ${GOVERNANCE_TITLE_MAX} characters.`
      : !ownerMemberId
        ? "Choose an owner."
        : !ISO_DATE.test(dueOn)
          ? "Choose a due date."
          : null;

  const isDirty = title !== ""
    || description !== ""
    || ownerMemberId !== ""
    || dueOn !== initialDueOnRef.current;

  async function submit() {
    if (missing || busy) return;
    const controller = new AbortController();
    controllerRef.current = controller;
    setBusy(true);
    setError("");
    try {
      const action = await addManagementReviewAction(
        access,
        review.review.id,
        {
          title: title.trim(),
          description: description.trim() || null,
          ownerMemberId,
          dueOn,
        },
        requestIdRef.current,
        withRequestTimeout(controller.signal),
      );
      if (controller.signal.aborted) return;
      requestIdRef.current = createRequestId("mact");
      onSaved(action);
    } catch (failure: unknown) {
      if (controller.signal.aborted) return;
      if (failure instanceof ApiError && (failure.status === 401 || failure.status === 403)) {
        onAccessChange(failure);
        return;
      }
      setError("Could not add the review action. Try again.");
    } finally {
      if (!controller.signal.aborted) setBusy(false);
    }
  }

  return (
    <FormDrawer
      title="Add review action"
      subtitle={review.review.title}
      isOpen
      onClose={onClose}
      onSubmit={() => void submit()}
      submitLabel="Add action"
      isSubmitting={busy}
      isDirty={isDirty}
      disabledReason={missing ?? undefined}
      error={error || undefined}
    >
      <TextInput
        label="Action title"
        value={title}
        onChange={setTitle}
        status={titleTooLong ? { type: "error", message: `Keep the action title within ${GOVERNANCE_TITLE_MAX} characters.` } : undefined}
        isDisabled={busy}
        width="100%"
      />
      <TextArea
        label="Details"
        value={description}
        onChange={setDescription}
        rows={3}
        maxLength={GOVERNANCE_TEXT_MAX}
        isOptional
        isDisabled={busy}
      />
      <PersonPicker
        access={access}
        role="operator"
        label="Owner"
        value={ownerMemberId}
        onChange={setOwnerMemberId}
        onAuthFailure={onAccessChange}
        isRequired
        isDisabled={busy}
      />
      <DateField
        label="Due date (UTC)"
        value={toDateValue(dueOn)}
        onChange={(value) => setDueOn(value ?? "")}
        isDisabled={busy}
        width="100%"
      />
    </FormDrawer>
  );
}
