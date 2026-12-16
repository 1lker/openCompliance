import { Button } from "@astryxdesign/core/Button";
import type { DateInputProps } from "@astryxdesign/core/DateInput";
import { Divider } from "@astryxdesign/core/Divider";
import { MultiSelector } from "@astryxdesign/core/MultiSelector";
import { Selector } from "@astryxdesign/core/Selector";
import { Text } from "@astryxdesign/core/Text";
import { TextArea } from "@astryxdesign/core/TextArea";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { ApiError } from "../shared/apiError";
import { createRequestId } from "../shared/requestId";
import { withRequestTimeout } from "../shared/timeouts";
import { DateField } from "../ui/DateField";
import { clearFieldProblem, fieldStatus, hasFieldProblems, type FieldProblems } from "../ui/feedback";
import { Actions, ContentStack, FormRow, TightStack } from "../ui/layout";
import { formatMultiFilterValue } from "../ui/layout/FilterBar";
import { FormSection } from "../ui/forms/FormSection";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { PersonPicker } from "../ui/pickers/PersonPicker";
import {
  DECISION_CATEGORY_LABELS,
  GOVERNANCE_MAX_SELECTIONS,
  GOVERNANCE_TEXT_MAX,
  GOVERNANCE_TITLE_MAX,
  MANAGEMENT_REVIEW_INPUT_BY_KEY,
  MANAGEMENT_REVIEW_INPUTS,
  REVIEW_INPUT_STATUS_LABELS,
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
import { Notice } from "../ui/states";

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
  return [{ name: "", roleTitle: "" }];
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
  onRefresh,
  onClose,
  onAccessChange,
}: {
  access: WorkspaceAccess;
  existing: ManagementReviewDetail | null;
  onSaved: (detail: ManagementReviewDetail, message: string) => void;
  onRefresh?: () => void;
  onClose: () => void;
  onAccessChange: (error?: ApiError) => void;
}) {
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
    existing !== null,
  );
  const nonconformitiesQuery = useEveryGovernanceRecord(
    governanceKeys.selectorNonconformities(access),
    readNonconformities,
    existing !== null,
  );
  const loadingLinks = existing !== null && (auditsQuery.status === "loading" || nonconformitiesQuery.status === "loading");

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
        return "Addressed review topics require a summary.";
      }
      if (item.status === "not_applicable" && !(item.notApplicableReason ?? "").trim()) {
        return "Review topics marked not applicable require a reason.";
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
          onRefresh?.();
          return;
        }
        if (failure.code === "management_review_completed") {
          setError("This management review is already completed and cannot be edited.");
          onRefresh?.();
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
      subtitle={existing ? `Saves draft revision ${existing.review.revision + 1} of ${existing.review.title}` : undefined}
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
      <FormSection title="Basics" description={existing ? undefined : "Record meeting details and attendees. Add topics and decisions on the review page."}>
        <TextInput
          label="Review title"
          value={title}
          onChange={setTitle}
          status={titleTooLong ? { type: "error", message: `Keep the title within ${GOVERNANCE_TITLE_MAX} characters.` } : undefined}
          isDisabled={busy}
        />
        <DateField
          label="Meeting date (UTC)"
          value={toDateValue(reviewDate)}
          onChange={(value) => setReviewDate(value ?? "")}
          isDisabled={busy}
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
      </FormSection>
      <FormSection title="Attendees">
        <ContentStack>
          {attendeesTooMany && (
            <Notice
              status="error"
              title={`Record ${GOVERNANCE_MAX_SELECTIONS} or fewer attendees.`}
            />
          )}
          {attendees.map((attendee, index) => {
            const nameTooLong = attendee.name.trim().length > GOVERNANCE_TITLE_MAX;
            const roleTooLong = attendee.roleTitle.trim().length > GOVERNANCE_TITLE_MAX;
            return (
              <TightStack key={index}>
                <FormRow>
                  <TextInput
                    label={`Attendee ${index + 1} name`}
                    value={attendee.name}
                    onChange={(name) => updateAttendee(index, { name })}
                    status={nameTooLong
                      ? { type: "error", message: `Keep each attendee name within ${GOVERNANCE_TITLE_MAX} characters.` }
                      : undefined}
                    isOptional
                    isDisabled={busy}
                  />
                  <TextInput
                    label={`Attendee ${index + 1} role`}
                    placeholder="Executive sponsor, compliance lead…"
                    value={attendee.roleTitle}
                    onChange={(roleTitle) => updateAttendee(index, { roleTitle })}
                    status={roleTooLong
                      ? { type: "error", message: `Keep each attendee role within ${GOVERNANCE_TITLE_MAX} characters.` }
                      : undefined}
                    isOptional
                    isDisabled={busy}
                  />
                </FormRow>
                {attendees.length > 1 && (
                  <Actions align="end">
                    <Button
                      label="Remove"
                      variant="ghost"
                      isDisabled={busy}
                      onClick={() => setAttendees((prev) => prev.filter((_, idx) => idx !== index))}
                    />
                  </Actions>
                )}
              </TightStack>
            );
          })}
          <Actions>
            <Button
              label="Add attendee"
              variant="secondary"
              isDisabled={busy}
              onClick={() => setAttendees((prev) => [...prev, { name: "", roleTitle: "" }])}
            />
          </Actions>
        </ContentStack>
      </FormSection>

      {existing !== null && (
        <>
          <FormSection title="Required review topics">
            <ContentStack>
              {MANAGEMENT_REVIEW_INPUTS.map((canonical) => {
                const current = inputs.find((item) => item.key === canonical.key) ?? {
                  key: canonical.key,
                  status: "pending" as const,
                  summary: "",
                  notApplicableReason: "",
                };
                return (
                  <TightStack key={canonical.key}>
                    <Text type="label">{canonical.order}. {canonical.topic}</Text>
                    <Text color="secondary">{canonical.guidance}</Text>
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
                  </TightStack>
                );
              })}
            </ContentStack>
          </FormSection>

          <FormSection title="Linked audits and corrective actions">
            <ContentStack>
              <MultiSelector
                triggerDisplay="labels"
                label="Internal audits reviewed"
                placeholder={loadingLinks ? "Loading internal audits" : "Choose internal audits"}
                formatValue={formatMultiFilterValue}
                options={auditOptions}
                value={internalAuditIds}
                onChange={setInternalAuditIds}
                status={linkedAuditsError ? { type: "error", message: linkedAuditsError } : undefined}
                isOptional
                isLoading={loadingLinks}
                isDisabled={busy}
              />
              <MultiSelector
                triggerDisplay="labels"
                label="Corrective actions reviewed"
                placeholder={loadingLinks ? "Loading corrective actions" : "Choose corrective actions"}
                formatValue={formatMultiFilterValue}
                options={nonconformityOptions}
                value={nonconformityIds}
                onChange={setNonconformityIds}
                status={linkedNonconformitiesError ? { type: "error", message: linkedNonconformitiesError } : undefined}
                isOptional
                isLoading={loadingLinks}
                isDisabled={busy}
              />
            </ContentStack>
          </FormSection>

          <FormSection title="Decisions">
            <ContentStack>
              {decisionsTooMany && (
                <Notice
                  status="error"
                  title={`Record ${GOVERNANCE_MAX_SELECTIONS} or fewer decisions.`}
                />
              )}
              {decisions.map((decision, index) => (
                <TightStack key={index}>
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
                  />
                  <TextArea
                    label={`Decision ${index + 1} summary`}
                    value={decision.summary}
                    onChange={(value) => updateDecision(index, { summary: value })}
                    rows={2}
                    maxLength={GOVERNANCE_TEXT_MAX}
                    isDisabled={busy}
                  />
                  <Actions align="end">
                    <Button
                      label="Remove decision"
                      variant="ghost"
                      isDisabled={busy}
                      onClick={() => setDecisions((prev) => prev.filter((_, idx) => idx !== index))}
                    />
                  </Actions>
                </TightStack>
              ))}
              <Actions>
                <Button
                  label="Add decision"
                  variant="secondary"
                  isDisabled={busy}
                  onClick={() => setDecisions((prev) => [...prev, { category: "continual_improvement", summary: "" }])}
                />
              </Actions>
            </ContentStack>
          </FormSection>
        </>
      )}
    </FormDrawer>
  );
}

function buildReviewRevisionPayload(
  detail: ManagementReviewDetail,
  patch: Partial<Pick<SaveManagementReviewInput, "inputs" | "decisions">>,
): SaveManagementReviewInput {
  const { review } = detail;
  return {
    title: review.title,
    reviewDate: review.reviewDate,
    attendees: review.attendees.map((entry) => ({
      ...(entry.memberId ? { memberId: entry.memberId } : {}),
      name: entry.name,
      roleTitle: entry.roleTitle,
    })),
    inputs: patch.inputs ?? initialInputs(detail).map((item) => ({
      key: item.key,
      status: item.status,
      ...(item.status === "addressed" ? { summary: (item.summary ?? "").trim() } : {}),
      ...(item.status === "not_applicable" ? { notApplicableReason: (item.notApplicableReason ?? "").trim() } : {}),
    })),
    decisions: patch.decisions ?? review.decisions.map((item) => ({
      category: item.category,
      summary: item.summary,
    })),
    summary: review.summary ?? null,
    internalAuditIds: detail.linkedAudits.map((audit) => audit.id),
    nonconformityIds: detail.linkedNonconformities.map((nc) => nc.id),
  };
}

/** Edits a single required review topic on a draft management review without opening the full draft form. */
export function EditReviewInputDrawer({
  access,
  detail,
  inputKey,
  onSaved,
  onRefresh,
  onClose,
  onAccessChange,
}: {
  access: WorkspaceAccess;
  detail: ManagementReviewDetail;
  inputKey: ManagementReviewInputKey;
  onSaved: (updated: ManagementReviewDetail, message: string) => void;
  onRefresh?: () => void;
  onClose: () => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const canonical = MANAGEMENT_REVIEW_INPUT_BY_KEY[inputKey];
  const existingEntry = detail.review.inputs.find((item) => item.key === inputKey);
  const initialRef = useRef({
    status: (existingEntry?.status ?? "pending") as ManagementReviewInputStatus,
    summary: existingEntry?.summary ?? "",
    notApplicableReason: existingEntry?.notApplicableReason ?? "",
  });
  const [status, setStatus] = useState<ManagementReviewInputStatus>(initialRef.current.status);
  const [summary, setSummary] = useState(initialRef.current.summary);
  const [notApplicableReason, setNotApplicableReason] = useState(initialRef.current.notApplicableReason);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const requestIdRef = useRef(createRequestId("mrev-in"));
  const controllerRef = useRef<AbortController | null>(null);
  useEffect(() => () => controllerRef.current?.abort(), []);

  const missing = status === "addressed" && !summary.trim()
    ? "Enter a summary for this topic."
    : status === "not_applicable" && !notApplicableReason.trim()
      ? "Enter a reason why this topic is not applicable."
      : null;

  const isDirty = status !== initialRef.current.status
    || summary !== initialRef.current.summary
    || notApplicableReason !== initialRef.current.notApplicableReason;

  async function submit() {
    if (missing || busy) return;
    const controller = new AbortController();
    controllerRef.current = controller;
    setBusy(true);
    setError("");
    const updatedInputs = initialInputs(detail).map((item) => {
      if (item.key !== inputKey) {
        return {
          key: item.key,
          status: item.status,
          ...(item.status === "addressed" ? { summary: (item.summary ?? "").trim() } : {}),
          ...(item.status === "not_applicable" ? { notApplicableReason: (item.notApplicableReason ?? "").trim() } : {}),
        };
      }
      return {
        key: item.key,
        status,
        ...(status === "addressed" ? { summary: summary.trim() } : {}),
        ...(status === "not_applicable" ? { notApplicableReason: notApplicableReason.trim() } : {}),
      };
    });
    try {
      const saved = await reviseManagementReview(
        access,
        detail.review.id,
        detail.review.revision,
        buildReviewRevisionPayload(detail, { inputs: updatedInputs }),
        requestIdRef.current,
        withRequestTimeout(controller.signal),
      );
      if (controller.signal.aborted) return;
      requestIdRef.current = createRequestId("mrev-in");
      onSaved(saved, "Review topic updated.");
    } catch (failure: unknown) {
      if (controller.signal.aborted) return;
      if (failure instanceof ApiError && (failure.status === 401 || failure.status === 403)) {
        onAccessChange(failure);
        return;
      }
      if (failure instanceof GovernanceApiError) {
        if (failure.code === "management_review_completed") {
          setError("This management review is already completed and cannot be edited.");
          onRefresh?.();
          return;
        }
        if (failure.code === "stale_revision") {
          setError("This management review changed since you opened it. Close this panel and refresh.");
          onRefresh?.();
          return;
        }
      }
      setError("Could not update this review topic. Try again.");
    } finally {
      if (!controller.signal.aborted) setBusy(false);
    }
  }

  return (
    <FormDrawer
      title="Edit review topic"
      subtitle={`${canonical.order}. ${canonical.topic}`}
      size="wide"
      isOpen
      onClose={onClose}
      onSubmit={() => void submit()}
      submitLabel="Save topic"
      isSubmitting={busy}
      isDirty={isDirty}
      disabledReason={missing ?? undefined}
      error={error || undefined}
    >
      <Text color="secondary">{canonical.guidance}</Text>
      <Selector
        label="Topic status"
        options={INPUT_STATUS_OPTIONS}
        value={status}
        onChange={(value) => {
          if (value === "pending" || value === "addressed" || value === "not_applicable") setStatus(value);
        }}
        isDisabled={busy}
      />
      {status === "addressed" && (
        <TextArea
          label="Summary"
          value={summary}
          onChange={setSummary}
          rows={4}
          maxLength={GOVERNANCE_TEXT_MAX}
          isDisabled={busy}
        />
      )}
      {status === "not_applicable" && (
        <TextArea
          label="Reason not applicable"
          value={notApplicableReason}
          onChange={setNotApplicableReason}
          rows={3}
          maxLength={GOVERNANCE_TEXT_MAX}
          isDisabled={busy}
        />
      )}
    </FormDrawer>
  );
}

/** Records a new leadership decision on a draft management review. */
export function AddReviewDecisionDrawer({
  access,
  detail,
  onSaved,
  onRefresh,
  onClose,
  onAccessChange,
}: {
  access: WorkspaceAccess;
  detail: ManagementReviewDetail;
  onSaved: (updated: ManagementReviewDetail, message: string) => void;
  onRefresh?: () => void;
  onClose: () => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const [category, setCategory] = useState<ManagementReviewDecisionCategory>("continual_improvement");
  const [summary, setSummary] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const requestIdRef = useRef(createRequestId("mrev-dec"));
  const controllerRef = useRef<AbortController | null>(null);
  useEffect(() => () => controllerRef.current?.abort(), []);

  const atLimit = detail.review.decisions.length >= GOVERNANCE_MAX_SELECTIONS;
  const missing = atLimit
    ? `Record ${GOVERNANCE_MAX_SELECTIONS} or fewer decisions.`
    : !summary.trim()
      ? "Enter a decision summary."
      : null;
  const isDirty = category !== "continual_improvement" || summary !== "";

  async function submit() {
    if (missing || busy) return;
    const controller = new AbortController();
    controllerRef.current = controller;
    setBusy(true);
    setError("");
    const nextDecisions: ManagementReviewDecision[] = [
      ...detail.review.decisions.map((item) => ({ category: item.category, summary: item.summary })),
      { category, summary: summary.trim() },
    ];
    try {
      const saved = await reviseManagementReview(
        access,
        detail.review.id,
        detail.review.revision,
        buildReviewRevisionPayload(detail, { decisions: nextDecisions }),
        requestIdRef.current,
        withRequestTimeout(controller.signal),
      );
      if (controller.signal.aborted) return;
      requestIdRef.current = createRequestId("mrev-dec");
      onSaved(saved, "Decision recorded.");
    } catch (failure: unknown) {
      if (controller.signal.aborted) return;
      if (failure instanceof ApiError && (failure.status === 401 || failure.status === 403)) {
        onAccessChange(failure);
        return;
      }
      if (failure instanceof GovernanceApiError) {
        if (failure.code === "management_review_completed") {
          setError("This management review is already completed and cannot be edited.");
          onRefresh?.();
          return;
        }
        if (failure.code === "stale_revision") {
          setError("This management review changed since you opened it. Close this panel and refresh.");
          onRefresh?.();
          return;
        }
      }
      setError("Could not record the decision. Try again.");
    } finally {
      if (!controller.signal.aborted) setBusy(false);
    }
  }

  return (
    <FormDrawer
      title="Add decision"
      subtitle={detail.review.title}
      size="wide"
      isOpen
      onClose={onClose}
      onSubmit={() => void submit()}
      submitLabel="Add decision"
      isSubmitting={busy}
      isDirty={isDirty}
      disabledReason={missing ?? undefined}
      error={error || undefined}
    >
      <Selector
        label="Category"
        options={DECISION_CATEGORY_OPTIONS}
        value={category}
        onChange={(value) => {
          if (
            value === "continual_improvement"
            || value === "isms_changes"
            || value === "resource_allocation"
            || value === "general"
          ) {
            setCategory(value);
          }
        }}
        isDisabled={busy}
      />
      <TextArea
        label="Decision summary"
        value={summary}
        onChange={setSummary}
        rows={4}
        maxLength={GOVERNANCE_TEXT_MAX}
        isDisabled={busy}
      />
    </FormDrawer>
  );
}

type ReviewActionField = "title" | "owner" | "dueOn";

/** What the action still needs, by field. The form says it for a field once the person leaves it, and for every field on submit. */
function reviewActionProblems(title: string, ownerMemberId: string, dueOn: string): FieldProblems<ReviewActionField> {
  const problems: FieldProblems<ReviewActionField> = {};
  if (!title.trim()) problems.title = "Enter an action title.";
  else if (title.trim().length > GOVERNANCE_TITLE_MAX) {
    problems.title = `Keep the action title within ${GOVERNANCE_TITLE_MAX} characters.`;
  }
  if (!ownerMemberId) problems.owner = "Choose an owner.";
  if (!ISO_DATE.test(dueOn)) problems.dueOn = "Choose a due date.";
  return problems;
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
  const [problems, setProblems] = useState<FieldProblems<ReviewActionField>>({});
  const requestIdRef = useRef(createRequestId("mact"));
  const controllerRef = useRef<AbortController | null>(null);
  useEffect(() => () => controllerRef.current?.abort(), []);

  const clear = (field: ReviewActionField) => setProblems((current) => clearFieldProblem(current, field));
  /** The person left the title: say what it still needs. */
  const checkTitle = () => {
    const found = reviewActionProblems(title, ownerMemberId, dueOn).title;
    setProblems((current) => (found ? { ...current, title: found } : clearFieldProblem(current, "title")));
  };
  const titleTooLong = title.trim().length > GOVERNANCE_TITLE_MAX;

  const isDirty = title !== ""
    || description !== ""
    || ownerMemberId !== ""
    || dueOn !== initialDueOnRef.current;

  async function submit() {
    if (busy) return;
    const found = reviewActionProblems(title, ownerMemberId, dueOn);
    setProblems(found);
    if (hasFieldProblems(found)) return;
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
      size="wide"
      isOpen
      onClose={onClose}
      onSubmit={() => void submit()}
      submitLabel="Add action"
      isSubmitting={busy}
      isDirty={isDirty}
      error={error || undefined}
    >
      <TextInput
        label="Action title"
        value={title}
        onChange={(value) => { setTitle(value); clear("title"); }}
        onBlur={checkTitle}
        status={fieldStatus(problems, "title")
          ?? (titleTooLong ? { type: "error", message: `Keep the action title within ${GOVERNANCE_TITLE_MAX} characters.` } : undefined)}
        isDisabled={busy}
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
        onChange={(value) => { setOwnerMemberId(value); clear("owner"); }}
        onAuthFailure={onAccessChange}
        isRequired
        status={fieldStatus(problems, "owner")}
        isDisabled={busy}
      />
      <DateField
        label="Due date (UTC)"
        value={toDateValue(dueOn)}
        onChange={(value) => { setDueOn(value ?? ""); clear("dueOn"); }}
        status={fieldStatus(problems, "dueOn")}
        isDisabled={busy}
      />
    </FormDrawer>
  );
}
