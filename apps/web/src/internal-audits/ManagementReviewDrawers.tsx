import { formatCount } from "../ui/format";
import { i18n } from "../i18n";
import { auditText } from "../i18n/audit-review";
import { useTranslation } from "react-i18next";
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
import type { SavedField } from "../shared/savedChanges";
import { withRequestTimeout } from "../shared/timeouts";
import { DateField } from "../ui/DateField";
import { DateText } from "../ui/DateText";
import { clearFieldProblem, fieldStatus, hasFieldProblems, type FieldProblems } from "../ui/feedback";
import { Actions, ContentStack, FormRow, TightStack } from "../ui/layout";
import { formatMultiFilterValue } from "../ui/layout/FilterBar";
import { FormSection } from "../ui/forms/FormSection";
import { SavedChangesNotice } from "../ui/forms/SavedChangesNotice";
import { rereadFailure, useNewerRecord } from "../ui/forms/useNewerRecord";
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
  readManagementReview,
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
import { type MissingInput, useMissingInput } from "../ui/forms/useMissingInput";

const ISO_DATE = /^\d{4}-\d{2}-\d{2}$/;

function toDateValue(value: string): DateInputProps["value"] {
  return ISO_DATE.test(value) ? (value as DateInputProps["value"]) : undefined;
}

const INPUT_STATUS_OPTIONS = (Object.keys(REVIEW_INPUT_STATUS_LABELS) as ManagementReviewInputStatus[]).map(
  (value) => ({ value, get label() { return REVIEW_INPUT_STATUS_LABELS[value]; } }),
);

const DECISION_CATEGORY_OPTIONS = (
  Object.keys(DECISION_CATEGORY_LABELS) as ManagementReviewDecisionCategory[]
).map((value) => ({ value, get label() { return DECISION_CATEGORY_LABELS[value]; } }));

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

/** The form's fields as the review has them, or as a new review starts. */
function reviewValues(existing: ManagementReviewDetail | null) {
  const review = existing?.review;
  return {
    title: review?.title ?? "",
    reviewDate: review?.reviewDate ?? todayUtcDate(),
    summary: review?.summary ?? "",
    attendees: initialAttendees(existing),
    inputs: initialInputs(existing),
    decisions: existing?.review.decisions.length ? existing.review.decisions.map((d) => ({ ...d })) : [],
    internalAuditIds: existing?.linkedAudits.map((audit) => audit.id) ?? [],
    nonconformityIds: existing?.linkedNonconformities.map((nc) => nc.id) ?? [],
  };
}
type ReviewValues = ReturnType<typeof reviewValues>;
/** The review with each topic as a field of its own, so two people who worked on different topics both keep theirs. */
type ReviewFields = Omit<ReviewValues, "inputs"> & Record<ManagementReviewInputKey, ManagementReviewInputItem>;

function reviewFields({ inputs, ...values }: ReviewValues): ReviewFields {
  const topics = Object.fromEntries(inputs.map((item) => [item.key, item])) as Record<ManagementReviewInputKey, ManagementReviewInputItem>;
  return { ...values, ...topics };
}

/**
 * Create or revise a management review draft (DESIGN.md pattern 2).
 * Captures meeting date, attendees, all 8 ISO/IEC 27001 clause 9.3.2 agenda inputs,
 * linked internal audits & nonconformities, and clause 9.3.3 decisions.
 */
export function ManagementReviewFormDrawer({
  access,
  existing: opened,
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
  const { t } = useTranslation("audit-review");
  // The record as the form opened it: a background refresh must not move the revision a save is made on.
  const [existing, setExisting] = useState(opened);
  const initial = reviewValues(existing);

  const [title, setTitle] = useState(initial.title);
  const [reviewDate, setReviewDate] = useState(initial.reviewDate);
  const [summary, setSummary] = useState(initial.summary);
  const [attendees, setAttendees] = useState<ManagementReviewAttendee[]>(initial.attendees);
  const [inputs, setInputs] = useState<ManagementReviewInputItem[]>(initial.inputs);
  const [decisions, setDecisions] = useState<ManagementReviewDecision[]>(initial.decisions);
  const [internalAuditIds, setInternalAuditIds] = useState<string[]>(initial.internalAuditIds);
  const [nonconformityIds, setNonconformityIds] = useState<string[]>(initial.nonconformityIds);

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
      map.set(audit.id, { value: audit.id, label: t("auditLink", { id: audit.id, title: audit.title }) });
    }
    for (const audit of auditsQuery.items) {
      map.set(audit.id, { value: audit.id, label: t("auditLink", { id: audit.id, title: audit.title }) });
    }
    return [...map.values()];
  }, [auditsQuery.items, existing?.linkedAudits, t]);

  const nonconformityOptions = useMemo(() => {
    const map = new Map<string, { value: string; label: string }>();
    for (const nc of existing?.linkedNonconformities ?? []) {
      map.set(nc.id, { value: nc.id, label: t("actionLink", { id: nc.id, title: nc.title }) });
    }
    for (const nc of nonconformitiesQuery.items) {
      map.set(nc.id, { value: nc.id, label: t("actionLink", { id: nc.id, title: nc.title }) });
    }
    return [...map.values()];
  }, [existing?.linkedNonconformities, nonconformitiesQuery.items, t]);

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
    ? t("auditLimit", { limit: GOVERNANCE_MAX_SELECTIONS })
    : null;
  const linkedNonconformitiesError = nonconformityIds.length > GOVERNANCE_MAX_SELECTIONS
    ? t("correctionLimit", { limit: GOVERNANCE_MAX_SELECTIONS })
    : null;

  const missing = ((): MissingInput<string> | null => {
    if (!title.trim()) return ["title", t("enterAManagementReviewTitle")];
    if (titleTooLong) return ["title", t("titleLimit", { limit: GOVERNANCE_TITLE_MAX })];
    if (!ISO_DATE.test(reviewDate)) return ["date", t("chooseTheMeetingDate")];
    if (attendeesTooMany) return ["attendees", t("attendeeLimit", { limit: GOVERNANCE_MAX_SELECTIONS })];
    for (const [index, entry] of attendees.entries()) {
      if (entry.name.trim().length > GOVERNANCE_TITLE_MAX) {
        return [`name-${index}`, t("nameLimit", { limit: GOVERNANCE_TITLE_MAX })];
      }
      if (entry.roleTitle.trim().length > GOVERNANCE_TITLE_MAX) {
        return [`role-${index}`, t("roleLimit", { limit: GOVERNANCE_TITLE_MAX })];
      }
    }
    for (const [index, entry] of attendees.entries()) {
      if (entry.name.trim() && !entry.roleTitle.trim()) return [`role-${index}`, t("enterRole", { name: entry.name.trim() })];
    }
    for (const item of inputs) {
      if (item.status === "addressed" && !(item.summary ?? "").trim()) {
        return [`topic-${item.key}`, t("addressedReviewTopicsRequireASummary")];
      }
      if (item.status === "not_applicable" && !(item.notApplicableReason ?? "").trim()) {
        return [`topic-${item.key}`, t("reviewTopicsMarkedNotApplicableRequireAReason")];
      }
    }
    if (linkedAuditsError) return ["audits", linkedAuditsError];
    if (linkedNonconformitiesError) return ["nonconformities", linkedNonconformitiesError];
    if (decisionsTooMany) return ["decisions", t("decisionLimit", { limit: GOVERNANCE_MAX_SELECTIONS })];
    for (const [index, decision] of decisions.entries()) {
      if (!decision.summary.trim()) return [`decision-${index}`, t("enterASummaryForEachRecordedDecisionOr")];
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
  }) !== serializeReviewSnapshot(initial);

  async function submit() {
    if (missing || busy) return;
    const controller = new AbortController();
    controllerRef.current = controller;
    newer.onSave();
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
      onSaved(saved, existing ? t("managementReviewDraftSaved") : t("managementReviewCreated"));
    } catch (failure: unknown) {
      if (controller.signal.aborted) return;
      if (failure instanceof ApiError && (failure.status === 401 || failure.status === 403)) {
        onAccessChange(failure);
        return;
      }
      if (failure instanceof GovernanceApiError) {
        if (failure.code === "stale_revision" && existing) {
          onRefresh?.();
          const latest = await readManagementReview(access, existing.review.id, withRequestTimeout(controller.signal)).catch(rereadFailure(onAccessChange));
          if (controller.signal.aborted || latest === null) return;
          if (latest && latest.review.revision > existing.review.revision) setExisting(latest);
          else setError(t("couldNotSaveTheManagementReviewTryAgain"));
          return;
        }
        if (failure.code === "management_review_completed") {
          setError(t("thisManagementReviewIsAlreadyCompletedAndCannot"));
          onRefresh?.();
          return;
        }
      }
      setError(t("couldNotSaveTheManagementReviewTryAgain"));
    } finally {
      if (!controller.signal.aborted) setBusy(false);
    }
  }

  const list = (items: readonly string[]) => (items.length > 0 ? new Intl.ListFormat(i18n.language).format(items) : t("notSet"));
  const names = (ids: readonly string[], options: readonly { value: string; label: string }[]) =>
    list(ids.map((id) => options.find((option) => option.value === id)?.label ?? id));
  const changedFields: SavedField<ReviewFields>[] = [
    { key: "title", label: t("reviewTitle"), show: (shown) => shown.title },
    { key: "reviewDate", label: t("meetingDateUTC"), show: (shown) => (shown.reviewDate ? <DateText value={shown.reviewDate} /> : t("notSet")) },
    { key: "summary", label: t("meetingSummary"), show: (shown) => shown.summary || t("notSet") },
    { key: "attendees", label: t("attendees"), show: (shown) => list(shown.attendees.map(({ name, roleTitle }) => [name, roleTitle].filter(Boolean).join(" · ")).filter(Boolean)) },
    ...MANAGEMENT_REVIEW_INPUTS.map(({ key, topic }): SavedField<ReviewFields> => ({
      key, label: topic,
      show: ({ [key]: item }) => [
        REVIEW_INPUT_STATUS_LABELS[item.status],
        item.status === "addressed" ? item.summary : item.status === "not_applicable" ? item.notApplicableReason : "",
      ].filter(Boolean).join(" · "),
    })),
    { key: "decisions", label: t("decisions"), show: (shown) => list(shown.decisions.map(({ category, summary }) => `${DECISION_CATEGORY_LABELS[category]} · ${summary}`)) },
    { key: "internalAuditIds", label: t("internalAuditsReviewed"), show: (shown) => names(shown.internalAuditIds, auditOptions) },
    { key: "nonconformityIds", label: t("correctiveActionsReviewed"), show: (shown) => names(shown.nonconformityIds, nonconformityOptions) },
  ];
  const newer = useNewerRecord<ReviewFields>({
    record: existing?.review,
    valuesOf: () => reviewFields(initial),
    draft: reviewFields({ title, reviewDate, summary, attendees, inputs, decisions, internalAuditIds, nonconformityIds }),
    fields: changedFields,
    apply: (merged) => {
      setTitle(merged.title);
      setReviewDate(merged.reviewDate);
      setSummary(merged.summary);
      setAttendees(merged.attendees);
      setInputs(MANAGEMENT_REVIEW_INPUTS.map(({ key }) => merged[key]));
      setDecisions(merged.decisions);
      setInternalAuditIds(merged.internalAuditIds);
      setNonconformityIds(merged.nonconformityIds);
    },
    isBusy: busy,
    hasError: error !== "",
    resend: () => void submit(),
  });

  const { showMissing, missingStatus } = useMissingInput(attendeesTooMany || decisionsTooMany ? null : missing);
  return (
    <FormDrawer
      title={existing ? t("editManagementReview") : t("newManagementReview")}
      subtitle={existing
        ? t("draftRevision", { revision: formatCount(existing.review.revision + 1), title: existing.review.title })
        : undefined}
      size="wide"
      isOpen
      onClose={onClose}
      onSubmit={() => void submit()}
      submitLabel={existing ? t("saveDraft") : t("createReview")}
      isSubmitting={busy}
      isDirty={isDirty}
      onMissing={showMissing} disabledReason={attendeesTooMany ? t("attendeeLimit", { limit: GOVERNANCE_MAX_SELECTIONS }) : decisionsTooMany ? t("decisionLimit", { limit: GOVERNANCE_MAX_SELECTIONS }) : undefined}
      error={error || undefined}
    >
      {newer.changes.length > 0 && <SavedChangesNotice changes={newer.changes} />}
      <FormSection title={t("basics")} description={existing ? undefined : t("recordMeetingDetailsAndAttendeesAddTopicsAnd")}>
        <TextInput
          label={t("reviewTitle")}
          value={title}
          onChange={setTitle}
          status={missingStatus("title") ?? (titleTooLong ? { type: "error", message: t("titleLimit", { limit: GOVERNANCE_TITLE_MAX }) } : undefined)}
          isDisabled={busy}
        />
        <DateField
          label={t("meetingDateUTC")} status={missingStatus("date")}
          value={toDateValue(reviewDate)}
          onChange={(value) => setReviewDate(value ?? "")}
          isDisabled={busy}
        />
        <TextArea
          label={t("meetingSummary")}
          value={summary}
          onChange={setSummary}
          rows={3}
          maxLength={GOVERNANCE_TEXT_MAX}
          isOptional
          isDisabled={busy}
        />
      </FormSection>
      <FormSection
        title={t("attendees")}
        actions={(
          <Button
            label={t("addAttendee")}
            variant="secondary"
            isDisabled={busy}
            onClick={() => setAttendees((prev) => [...prev, { name: "", roleTitle: "" }])}
          />
        )}
      >
        <ContentStack>
          {attendeesTooMany && (
            <Notice
              status="error"
              title={t("attendeeLimit", { limit: GOVERNANCE_MAX_SELECTIONS })}
            />
          )}
          {attendees.map((attendee, index) => {
            const nameTooLong = attendee.name.trim().length > GOVERNANCE_TITLE_MAX;
            const roleTooLong = attendee.roleTitle.trim().length > GOVERNANCE_TITLE_MAX;
            return (
              <TightStack key={index}>
                <FormRow>
                  <TextInput
                    label={t("attendeeName", { number: formatCount(index + 1) })}
                    value={attendee.name}
                    onChange={(name) => updateAttendee(index, { name })}
                    status={missingStatus(`name-${index}`) ?? (nameTooLong
                      ? { type: "error", message: t("nameLimit", { limit: GOVERNANCE_TITLE_MAX }) }
                      : undefined)}
                    isOptional
                    isDisabled={busy}
                  />
                  <TextInput
                    label={t("attendeeRole", { number: formatCount(index + 1) })}
                    placeholder={t("executiveSponsorComplianceLead")}
                    value={attendee.roleTitle}
                    onChange={(roleTitle) => updateAttendee(index, { roleTitle })}
                    status={missingStatus(`role-${index}`) ?? (roleTooLong
                      ? { type: "error", message: t("roleLimit", { limit: GOVERNANCE_TITLE_MAX }) }
                      : undefined)}
                    isOptional
                    isDisabled={busy}
                  />
                </FormRow>
                {attendees.length > 1 && (
                  <Actions align="end">
                    <Button
                      label={t("remove")}
                      variant="ghost"
                      isDisabled={busy}
                      onClick={() => setAttendees((prev) => prev.filter((_, idx) => idx !== index))}
                    />
                  </Actions>
                )}
              </TightStack>
            );
          })}
        </ContentStack>
      </FormSection>

      {existing !== null && (
        <>
          <FormSection title={t("requiredReviewTopics")}>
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
                    <Text type="label">{t("numberedTitle", { number: formatCount(canonical.order), title: canonical.topic })}</Text>
                    <Text color="secondary">{canonical.guidance}</Text>
                    <Selector
                      label={t("topicStatusLabel", { topic: canonical.topic })}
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
                        label={t("topicSummary", { topic: canonical.topic })} status={missingStatus(`topic-${canonical.key}`)}
                        value={current.summary ?? ""}
                        onChange={(value) => updateInput(canonical.key, { summary: value })}
                        rows={2}
                        maxLength={GOVERNANCE_TEXT_MAX}
                        isDisabled={busy}
                      />
                    )}
                    {current.status === "not_applicable" && (
                      <TextArea
                        label={t("topicReason", { topic: canonical.topic })} status={missingStatus(`topic-${canonical.key}`)}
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

          <FormSection title={t("linkedAuditsAndCorrectiveActions")}>
            <ContentStack>
              <MultiSelector
                triggerDisplay="labels"
                label={t("internalAuditsReviewed")}
                placeholder={loadingLinks ? t("loadingInternalAudits") : t("chooseInternalAudits")}
                formatValue={formatMultiFilterValue}
                options={auditOptions}
                value={internalAuditIds}
                onChange={setInternalAuditIds}
                status={missingStatus("audits") ?? (linkedAuditsError ? { type: "error", message: linkedAuditsError } : undefined)}
                isOptional
                isLoading={loadingLinks}
                isDisabled={busy}
              />
              <MultiSelector
                triggerDisplay="labels"
                label={t("correctiveActionsReviewed")}
                placeholder={loadingLinks ? t("loadingCorrectiveActions") : t("chooseCorrectiveActions")}
                formatValue={formatMultiFilterValue}
                options={nonconformityOptions}
                value={nonconformityIds}
                onChange={setNonconformityIds}
                status={missingStatus("nonconformities") ?? (linkedNonconformitiesError ? { type: "error", message: linkedNonconformitiesError } : undefined)}
                isOptional
                isLoading={loadingLinks}
                isDisabled={busy}
              />
            </ContentStack>
          </FormSection>

          <FormSection
            title={t("decisions")}
            actions={(
              <Button
                label={t("addDecision")}
                variant="secondary"
                isDisabled={busy}
                onClick={() => setDecisions((prev) => [...prev, { category: "continual_improvement", summary: "" }])}
              />
            )}
          >
            <ContentStack>
              {decisionsTooMany && (
                <Notice
                  status="error"
                  title={t("decisionLimit", { limit: GOVERNANCE_MAX_SELECTIONS })}
                />
              )}
              {decisions.map((decision, index) => (
                <TightStack key={index}>
                  <Selector
                    label={t("decisionCategory", { number: formatCount(index + 1) })}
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
                    label={t("numberedSummary", { number: formatCount(index + 1) })} status={missingStatus(`decision-${index}`)}
                    value={decision.summary}
                    onChange={(value) => updateDecision(index, { summary: value })}
                    rows={2}
                    maxLength={GOVERNANCE_TEXT_MAX}
                    isDisabled={busy}
                  />
                  <Actions align="end">
                    <Button
                      label={t("removeDecision")}
                      variant="ghost"
                      isDisabled={busy}
                      onClick={() => setDecisions((prev) => prev.filter((_, idx) => idx !== index))}
                    />
                  </Actions>
                </TightStack>
              ))}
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
  const { t } = useTranslation("audit-review");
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
    ? ["summary", t("enterASummaryForThisTopic")] as const
    : status === "not_applicable" && !notApplicableReason.trim()
      ? ["reason", t("enterAReasonWhyThisTopicIsNot")] as const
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
      onSaved(saved, t("reviewTopicUpdated"));
    } catch (failure: unknown) {
      if (controller.signal.aborted) return;
      if (failure instanceof ApiError && (failure.status === 401 || failure.status === 403)) {
        onAccessChange(failure);
        return;
      }
      if (failure instanceof GovernanceApiError) {
        if (failure.code === "management_review_completed") {
          setError(t("thisManagementReviewIsAlreadyCompletedAndCannot"));
          onRefresh?.();
          return;
        }
        if (failure.code === "stale_revision") {
          setError(t("thisManagementReviewChangedSinceYouOpenedIt"));
          onRefresh?.();
          return;
        }
      }
      setError(t("couldNotUpdateThisReviewTopicTryAgain"));
    } finally {
      if (!controller.signal.aborted) setBusy(false);
    }
  }

  const { showMissing, missingStatus } = useMissingInput(missing);
  return (
    <FormDrawer
      title={t("editReviewTopic")}
      subtitle={t("numberedTitle", { number: formatCount(canonical.order), title: canonical.topic })}
      size="wide"
      isOpen
      onClose={onClose}
      onSubmit={() => void submit()}
      submitLabel={t("saveTopic")}
      isSubmitting={busy}
      isDirty={isDirty}
      onMissing={showMissing}
      error={error || undefined}
    >
      <Text color="secondary">{canonical.guidance}</Text>
      <Selector
        label={t("topicStatus")}
        options={INPUT_STATUS_OPTIONS}
        value={status}
        onChange={(value) => {
          if (value === "pending" || value === "addressed" || value === "not_applicable") setStatus(value);
        }}
        isDisabled={busy}
      />
      {status === "addressed" && (
        <TextArea
          label={t("summary")} status={missingStatus("summary")}
          value={summary}
          onChange={setSummary}
          rows={4}
          maxLength={GOVERNANCE_TEXT_MAX}
          isDisabled={busy}
        />
      )}
      {status === "not_applicable" && (
        <TextArea
          label={t("reasonNotApplicable")} status={missingStatus("reason")}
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
  const { t } = useTranslation("audit-review");
  const [category, setCategory] = useState<ManagementReviewDecisionCategory>("continual_improvement");
  const [summary, setSummary] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const requestIdRef = useRef(createRequestId("mrev-dec"));
  const controllerRef = useRef<AbortController | null>(null);
  useEffect(() => () => controllerRef.current?.abort(), []);

  const atLimit = detail.review.decisions.length >= GOVERNANCE_MAX_SELECTIONS;
  const isDirty = category !== "continual_improvement" || summary !== "";

  async function submit() {
    if (atLimit || busy) return;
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
      onSaved(saved, t("decisionRecorded"));
    } catch (failure: unknown) {
      if (controller.signal.aborted) return;
      if (failure instanceof ApiError && (failure.status === 401 || failure.status === 403)) {
        onAccessChange(failure);
        return;
      }
      if (failure instanceof GovernanceApiError) {
        if (failure.code === "management_review_completed") {
          setError(t("thisManagementReviewIsAlreadyCompletedAndCannot"));
          onRefresh?.();
          return;
        }
        if (failure.code === "stale_revision") {
          setError(t("thisManagementReviewChangedSinceYouOpenedIt"));
          onRefresh?.();
          return;
        }
      }
      setError(t("couldNotRecordTheDecisionTryAgain"));
    } finally {
      if (!controller.signal.aborted) setBusy(false);
    }
  }

  const { showMissing, missingStatus } = useMissingInput(summary.trim() ? null : ["summary", t("enterADecisionSummary")]);
  return (
    <FormDrawer
      title={t("addDecision")}
      subtitle={detail.review.title}
      size="wide"
      isOpen
      onClose={onClose}
      onSubmit={() => void submit()}
      submitLabel={t("addDecision")}
      isSubmitting={busy}
      isDirty={isDirty}
      onMissing={showMissing} disabledReason={atLimit ? t("decisionLimit", { limit: GOVERNANCE_MAX_SELECTIONS }) : undefined}
      error={error || undefined}
    >
      <Selector
        label={t("category")}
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
        label={t("decisionSummary")} status={missingStatus("summary")}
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
  if (!title.trim()) problems.title = auditText("enterAnActionTitle");
  else if (title.trim().length > GOVERNANCE_TITLE_MAX) {
    problems.title = auditText("actionLimit", { limit: GOVERNANCE_TITLE_MAX });
  }
  if (!ownerMemberId) problems.owner = auditText("chooseAnOwner");
  if (!ISO_DATE.test(dueOn)) problems.dueOn = auditText("chooseADueDate");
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
  const { t } = useTranslation("audit-review");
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
      setError(t("couldNotAddTheReviewActionTryAgain"));
    } finally {
      if (!controller.signal.aborted) setBusy(false);
    }
  }

  return (
    <FormDrawer
      title={t("addReviewAction")}
      subtitle={review.review.title}
      size="wide"
      isOpen
      onClose={onClose}
      onSubmit={() => void submit()}
      submitLabel={t("addAction")}
      isSubmitting={busy}
      isDirty={isDirty}
      error={error || undefined}
    >
      <TextInput
        label={t("actionTitle")}
        value={title}
        onChange={(value) => { setTitle(value); clear("title"); }}
        onBlur={checkTitle}
        status={fieldStatus(problems, "title")
          ?? (titleTooLong ? { type: "error", message: t("actionLimit", { limit: GOVERNANCE_TITLE_MAX }) } : undefined)}
        isDisabled={busy}
      />
      <TextArea
        label={t("details")}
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
        label={t("owner")}
        value={ownerMemberId}
        onChange={(value) => { setOwnerMemberId(value); clear("owner"); }}
        onAuthFailure={onAccessChange}
        isRequired
        status={fieldStatus(problems, "owner")}
        isDisabled={busy}
      />
      <DateField
        label={t("dueDateUTC")}
        value={toDateValue(dueOn)}
        onChange={(value) => { setDueOn(value ?? ""); clear("dueOn"); }}
        status={fieldStatus(problems, "dueOn")}
        isDisabled={busy}
      />
    </FormDrawer>
  );
}
