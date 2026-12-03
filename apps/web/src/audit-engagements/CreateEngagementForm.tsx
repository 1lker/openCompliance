import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import type { ISODateString } from "@astryxdesign/core/Calendar";
import { DateInput } from "@astryxdesign/core/DateInput";
import { Divider } from "@astryxdesign/core/Divider";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { VStack } from "@astryxdesign/core/VStack";
import { useCallback, useEffect, useMemo, useRef, useState, type FormEvent, type RefObject } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import type { Statement } from "../applicability-statements/transport";
import { AssignmentMemberSelector } from "../assignment-members/AssignmentMemberSelector";
import { ControlScopeError } from "../controls/transport";
import CreateEngagementWindow from "./CreateEngagementWindow";
import { CreateEngagementSelectionPicker } from "./CreateEngagementSelectionPicker";
import EngagementStatementPicker from "./EngagementStatementPicker";
import { canonicalWindowSample, windowFits, type WindowSample } from "./githubWindowTransport";
import DocumentVersionPicker, { documentRecord, type SelectedDocumentPin } from "./DocumentVersionPicker";
import ManualEvidencePicker from "./ManualEvidencePicker";
import CreateEngagementProwler from "./ProwlerEvidencePicker";
import {
  canonicalizeProwlerSelections,
  canonicalizeSelections,
  isAuthError,
  isValidId,
  isValidIsoDate,
  isValidTitle,
  manualRecord,
  periodKey,
  prowlerRecord,
  prowlerRecordKey,
  selectionMatches,
  selectionRecord,
} from "./helpers";
import { createAuditEngagement } from "./transport";
import {
  EngagementApiError,
  type AuditEngagement,
  type AuditSelection,
  type PinnedProwlerCandidate,
  type RecordPeriod,
  type SelectedManualEvidence,
} from "./types";
import { useCreateEngagementCandidates } from "./useCreateEngagementCandidates";
import { useStableRequestId } from "./useStableRequestId";

type EngagementPins = {
  selections: AuditSelection[];
  manualEvidence: SelectedManualEvidence[];
  prowlerEvidence: PinnedProwlerCandidate[];
  documents: SelectedDocumentPin[];
  statement?: Statement;
  windowSample?: WindowSample;
};

function effectiveSelections(selections: AuditSelection[], samples: WindowSample["samples"] = []) {
  return canonicalizeSelections([...selections, ...samples.map((sample) => ({ kind: "check" as const, ...sample }))]);
}

function countSelections(pins: EngagementPins) {
  return effectiveSelections(pins.selections, pins.windowSample?.samples).length
    + pins.manualEvidence.length
    + pins.prowlerEvidence.length
    + pins.documents.length
    + Number(Boolean(pins.statement))
    + Number(Boolean(pins.windowSample));
}

function refusalSummary(count: number) {
  return count === 1
    ? "1 selected record cannot be included."
    : `${count} selected records cannot be included.`;
}

export function CreateEngagementForm({
  access,
  onCreated,
  onCancel,
  onAuthFailure,
  headingRef,
}: {
  access: WorkspaceAccess;
  onCreated: (engagement: AuditEngagement) => void;
  onCancel: () => void;
  onAuthFailure: (error?: ApiError) => void;
  headingRef: RefObject<HTMLHeadingElement | null>;
}) {
  const [title, setTitle] = useState("");
  const [reviewerMemberId, setReviewerMemberId] = useState("");
  const [returnedReviewerIds, setReturnedReviewerIds] = useState<ReadonlySet<string>>(() => new Set());
  const [periodFrom, setPeriodFrom] = useState("");
  const [periodUntil, setPeriodUntil] = useState("");
  const [pinned, setPinned] = useState<EngagementPins>({
    selections: [],
    manualEvidence: [],
    prowlerEvidence: [],
    documents: [],
  });
  const { selections, manualEvidence, prowlerEvidence, documents, statement, windowSample } = pinned;

  const [submitting, setSubmitting] = useState(false);
  const [submitError, setSubmitError] = useState("");
  const [refusal, setRefusal] = useState<{ period: string; records: readonly RecordPeriod[] }>();
  const formRef = useRef<HTMLFormElement>(null);
  const refusalBannerRef = useRef<HTMLDivElement>(null);
  const submittingRef = useRef(false);
  const scopeInvalid = useRef(false);
  const guardAccess = useCallback((failure?: ApiError) => {
    scopeInvalid.current = true;
    onAuthFailure(failure);
  }, [onAuthFailure]);

  useEffect(() => {
    headingRef.current?.focus();
  }, [headingRef]);

  const addSelection = useCallback((selection: AuditSelection) => {
    setPinned((prev) => {
      const next = { ...prev, selections: [...prev.selections, selection] };
      if (prev.selections.some((entry) => selectionMatches(entry, selection)) || countSelections(next) > 50) return prev;
      return next;
    });
  }, []);

  const removeSelection = useCallback((selection: AuditSelection) => {
    setPinned((prev) => ({
      ...prev,
      selections: prev.selections.filter((entry) => !selectionMatches(entry, selection)),
      windowSample: prev.windowSample && {
        ...prev.windowSample,
        samples: prev.windowSample.samples.filter((sample) => !selectionMatches({ kind: "check", ...sample }, selection)),
      },
    }));
  }, []);

  function pinManualEvidence(item: SelectedManualEvidence) {
    setPinned((prev) => {
      if (countSelections(prev) >= 50
        || prev.manualEvidence.some(({ selection }) => selection.controlId === item.selection.controlId
          && selection.manualEvidenceId === item.selection.manualEvidenceId)) return prev;
      return { ...prev, manualEvidence: [...prev.manualEvidence, item] };
    });
  }

  const pinProwlerEvidence = useCallback((item: PinnedProwlerCandidate) => {
    const key = prowlerRecordKey(item.selection.controlId, item.selection.prowlerEvidenceId);
    setPinned((prev) => {
      if (countSelections(prev) >= 50
        || prev.prowlerEvidence.some(({ selection }) =>
          prowlerRecordKey(selection.controlId, selection.prowlerEvidenceId) === key)) {
        return prev;
      }
      return { ...prev, prowlerEvidence: [...prev.prowlerEvidence, item] };
    });
  }, []);

  const removeProwlerEvidence = useCallback((item: PinnedProwlerCandidate) => {
    const key = prowlerRecordKey(item.selection.controlId, item.selection.prowlerEvidenceId);
    setPinned((prev) => ({
      ...prev,
      prowlerEvidence: prev.prowlerEvidence.filter(
        ({ selection }) => prowlerRecordKey(selection.controlId, selection.prowlerEvidenceId) !== key,
      ),
    }));
  }, []);

  const canonicalSelections = useMemo(() => effectiveSelections(selections, windowSample?.samples), [selections, windowSample]);
  const {
    signal,
    checkState,
    findingState,
    toggleCheckSelection,
    searchChecks,
    loadMoreChecks,
    loadFindingReports,
    loadMoreFindings,
  } = useCreateEngagementCandidates({
    access,
    selections: canonicalSelections,
    onAddSelection: addSelection,
    onRemoveSelection: removeSelection,
    onAuthFailure: guardAccess,
  });

  const canonicalManualSelections = useMemo(() => manualEvidence.map(({ selection }) => selection)
    .sort((a, b) => a.controlId.localeCompare(b.controlId) || a.manualEvidenceId.localeCompare(b.manualEvidenceId)), [manualEvidence]);
  const canonicalProwlerSelections = useMemo(
    () => canonicalizeProwlerSelections(prowlerEvidence.map(({ selection }) => selection)),
    [prowlerEvidence],
  );
  const canonicalDocumentSelections = useMemo(() => documents
    .map(({ pin }) => ({ controlId: pin.controlId, pinId: pin.id }))
    .sort((a, b) => a.controlId.localeCompare(b.controlId) || a.pinId.localeCompare(b.pinId)), [documents]);
  const normalizedTitle = title.trim();
  const normalizedReviewer = reviewerMemberId.trim();
  const periodValid = isValidIsoDate(periodFrom) && isValidIsoDate(periodUntil) && periodFrom < periodUntil;
  const reviewerValid = isValidId(normalizedReviewer)
    && normalizedReviewer !== access.memberId
    && returnedReviewerIds.has(normalizedReviewer);
  const titleValid = isValidTitle(normalizedTitle);
  const selectionCount = countSelections(pinned);
  // A refusal answers the period that was submitted and applies to the records still selected: once the
  // period changes the rows show the new answers, and a removed record no longer counts as refused.
  const selectedRecordKeys = useMemo(
    () => new Set([
      ...canonicalSelections.map(selectionRecord),
      ...manualEvidence.map(manualRecord),
      ...prowlerEvidence.map(prowlerRecord),
      ...documents.map(documentRecord),
    ].map(periodKey)),
    [canonicalSelections, documents, manualEvidence, prowlerEvidence],
  );
  const refused = useMemo(
    () => refusal?.period === `${periodFrom}/${periodUntil}`
      ? refusal.records.filter((entry) => selectedRecordKeys.has(periodKey(entry.record)))
      : [],
    [periodFrom, periodUntil, refusal, selectedRecordKeys],
  );
  const refusals = useMemo(
    () => new Map(refused.map((entry) => [periodKey(entry.record), entry])),
    [refused],
  );
  const windowValid = !windowSample || (windowFits(windowSample.window, periodFrom, periodUntil)
    && (windowSample.window.populationCount === 0 || windowSample.samples.length > 0));
  const canonicalWindow = useMemo(() => windowSample ? canonicalWindowSample(windowSample) : undefined, [windowSample]);
  const canSubmit = titleValid
    && reviewerValid
    && periodValid
    && selectionCount >= 1
    && selectionCount <= 50
    && windowValid;
  const missing = [
    !titleValid && "a title",
    !reviewerValid && "a reviewer",
    !periodValid && "a valid UTC period",
    selectionCount < 1 && "at least one evidence selection",
    !windowValid && "a collection window that fits the period with its sample",
  ].filter((entry): entry is string => Boolean(entry));

  const normalizedKey = useMemo(
    () =>
      JSON.stringify({
        workspaceId: access.workspaceId,
        memberId: access.memberId,
        title: normalizedTitle,
        reviewerMemberId: normalizedReviewer,
        periodFrom,
        periodUntil,
        selections: canonicalSelections,
        manualEvidenceSelections: canonicalManualSelections,
        prowlerEvidenceSelections: canonicalProwlerSelections,
        applicabilityStatementId: statement?.id,
        githubWindowSample: canonicalWindow,
        documentVersionSelections: canonicalDocumentSelections,
      }),
    [access.memberId, access.workspaceId, canonicalDocumentSelections, canonicalManualSelections, canonicalProwlerSelections, canonicalSelections, canonicalWindow, normalizedReviewer, normalizedTitle, periodFrom, periodUntil, statement?.id],
  );
  const { getRequestId, rotateRequestId } = useStableRequestId(normalizedKey);

  async function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!signal || signal.aborted || scopeInvalid.current || submittingRef.current || !canSubmit) return;

    submittingRef.current = true;
    setSubmitting(true);
    setSubmitError("");
    setRefusal(undefined);
    const requestId = getRequestId("eng");
    try {
      const created = await createAuditEngagement(
        {
          workspaceId: access.workspaceId,
          memberId: access.memberId,
          requestId,
          title: normalizedTitle,
          reviewerMemberId: normalizedReviewer,
          periodFrom,
          periodUntil,
          selections: canonicalSelections,
          ...(canonicalManualSelections.length ? { manualEvidenceSelections: canonicalManualSelections } : {}),
          ...(canonicalProwlerSelections.length ? { prowlerEvidenceSelections: canonicalProwlerSelections } : {}),
          ...(statement ? { applicabilityStatementId: statement.id } : {}),
          ...(canonicalWindow ? { githubWindowSample: canonicalWindow } : {}),
          ...(canonicalDocumentSelections.length ? { documentVersionSelections: canonicalDocumentSelections } : {}),
        },
        AbortSignal.any([signal, AbortSignal.timeout(10_000)]),
      );
      if (signal.aborted || scopeInvalid.current) return;
      // Retire committed request token and close form immediately before awaiting GET refresh.
      rotateRequestId();
      onCreated(created);
    } catch (error: unknown) {
      if (signal.aborted || scopeInvalid.current) return;
      if (isAuthError(error)) {
        guardAccess(error);
        return;
      }
      if (error instanceof ControlScopeError) {
        guardAccess();
        return;
      }
      if (error instanceof EngagementApiError) {
        if (error.code === "request_id_reused") {
          rotateRequestId();
          setSubmitError("This request ID was already used for different parameters. Submit again to retry with a new request ID.");
        } else if (error.code === "selection_unavailable") {
          if (error.refused.length > 0) {
            setRefusal({ period: `${periodFrom}/${periodUntil}`, records: error.refused });
            requestAnimationFrame(() => refusalBannerRef.current?.focus());
          } else {
            setSubmitError("The reviewer or a selected evidence record is unavailable in this workspace.");
          }
        } else if (error.code === "github_window_outside_engagement_period") {
          setSubmitError("The complete collection window must fit within the engagement’s UTC dates.");
        } else if (error.code === "invalid_github_window_sample" || error.code === "invalid_github_population"
          || error.code === "github_window_incomplete") {
          setSubmitError("This collection window or its exact sample is unavailable. Choose the window and sample again.");
        } else if (error.status === 404) {
          setSubmitError("The reviewer or a selected evidence record is unavailable in this workspace.");
        } else if (error.status === 400) {
          setSubmitError("Verify the title, reviewer member ID, UTC dates, and selected items.");
        } else {
          setSubmitError("Could not create the audit engagement. Try again.");
        }
      } else {
        setSubmitError("Could not create the audit engagement. Try again.");
      }
    } finally {
      submittingRef.current = false;
      if (!signal.aborted) setSubmitting(false);
    }
  }

  return (
    <VStack
      as="section"
      gap={5}
      className="engagements-detail-sheet engagements-form-section"
      aria-labelledby="create-engagement-heading"
    >
      <HStack gap={3} justify="between" vAlign="center" wrap="wrap">
        <Heading level={2} id="create-engagement-heading" tabIndex={-1} ref={headingRef}>
          Create audit engagement
        </Heading>
        <Button label="Cancel" variant="ghost" onClick={onCancel} isDisabled={submitting} />
      </HStack>

      <form ref={formRef} onSubmit={(event) => void handleSubmit(event)}>
        <VStack gap={4}>
          {refused.length > 0 && (
            <div ref={refusalBannerRef} tabIndex={-1}>
              <Banner
                status="warning"
                role="alert"
                title={refusalSummary(refused.length)}
                description="Each refused row is marked with the date that put it outside the period, or as unavailable. Your other input is kept."
                endContent={(
                  <Button
                    label="Go to first refused row"
                    variant="secondary"
                    onClick={() => formRef.current?.querySelector<HTMLElement>("[data-refused-row]")?.focus()}
                  />
                )}
              />
            </div>
          )}
          <TextInput
            label="Engagement title"
            description="Up to 160 characters."
            value={title}
            onChange={setTitle}
            isRequired
            isDisabled={submitting}
            status={
              title.trim().length > 0 && !titleValid
                ? { type: "error", message: "Title must be 1 to 160 printable characters." }
                : undefined
            }
          />

          <AssignmentMemberSelector
            access={access}
            role="reviewer"
            label="Reviewer member ID"
            description="Provisioned reviewer in this workspace (different from the operator)."
            placeholder="Select reviewer"
            value={reviewerMemberId}
            onChange={setReviewerMemberId}
            onReturnedIdsChange={setReturnedReviewerIds}
            onAuthFailure={(error) => guardAccess(error?.status === 404 ? undefined : error)}
            isRequired
            isDisabled={submitting}
            width="100%"
            status={
              reviewerMemberId.trim().length > 0 && !reviewerValid
                ? {
                    type: "error",
                    message:
                      normalizedReviewer === access.memberId
                        ? "Reviewer must be a different member from the operator."
                        : "Select a provisioned reviewer from the workspace members list.",
                  }
                : undefined
            }
          />

          <div className="engagements-period-grid">
            <DateInput
              label="Period start (UTC, inclusive)"
              description="First included UTC date."
              presentation="native"
              value={isValidIsoDate(periodFrom) ? (periodFrom as ISODateString) : undefined}
              onChange={(next) => setPeriodFrom(next ?? "")}
              isRequired
              isDisabled={submitting}
            />
            <DateInput
              label="Period end (UTC, exclusive)"
              description="First excluded UTC date."
              presentation="native"
              value={isValidIsoDate(periodUntil) ? (periodUntil as ISODateString) : undefined}
              onChange={(next) => setPeriodUntil(next ?? "")}
              isRequired
              isDisabled={submitting}
              status={
                isValidIsoDate(periodFrom) && isValidIsoDate(periodUntil) && periodFrom >= periodUntil
                  ? { type: "error", message: "Period end must be after period start." }
                  : undefined
              }
            />
          </div>

          <Divider />

          <CreateEngagementSelectionPicker
            periodFrom={periodFrom}
            periodUntil={periodUntil}
            selections={canonicalSelections}
            canonicalSelections={canonicalSelections}
            manualEvidence={manualEvidence}
            prowlerEvidence={prowlerEvidence}
            statementSelected={Boolean(statement)}
            windowSelected={Boolean(windowSample)}
            manualEvidencePicker={(
              <ManualEvidencePicker
                access={access}
                periodFrom={periodFrom}
                periodUntil={periodUntil}
                selected={manualEvidence}
                atLimit={selectionCount >= 50}
                disabled={submitting}
                onPin={pinManualEvidence}
                onAuthFailure={guardAccess}
              />
            )}
            checkState={checkState}
            findingState={findingState}
            submitting={submitting}
            onToggleCheck={(check) => void toggleCheckSelection(check)}
            onSearchChecks={searchChecks}
            onLoadMoreChecks={() => void loadMoreChecks()}
            onLoadFindingReports={(findingId, beforeRevision) => void loadFindingReports(findingId, beforeRevision)}
            onLoadMoreFindings={() => void loadMoreFindings()}
            onAddSelection={addSelection}
            onRemoveSelection={removeSelection}
            onRemoveManualEvidence={(item) => setPinned((prev) => ({
              ...prev, manualEvidence: prev.manualEvidence.filter((entry) => entry !== item),
            }))}
            onRemoveProwlerEvidence={removeProwlerEvidence}
            refusals={refusals}
            onAuthFailure={guardAccess}
          />

          <DocumentVersionPicker
            access={access}
            periodFrom={periodFrom}
            periodUntil={periodUntil}
            selected={documents}
            atLimit={selectionCount >= 50}
            disabled={submitting}
            onSelect={(item) => setPinned((prev) => prev.documents.some(({ pin }) => pin.id === item.pin.id)
              ? prev : { ...prev, documents: [...prev.documents, item] })}
            onRemove={(item) => setPinned((prev) => ({ ...prev, documents: prev.documents.filter((entry) => entry !== item) }))}
            onAuthFailure={guardAccess}
          />

          <CreateEngagementProwler
            access={access}
            periodFrom={periodFrom}
            periodUntil={periodUntil}
            selected={prowlerEvidence}
            atLimit={selectionCount >= 50}
            disabled={submitting}
            onPin={pinProwlerEvidence}
            onRemove={removeProwlerEvidence}
            onAuthFailure={guardAccess}
          />

          <EngagementStatementPicker
            access={access} pinned={statement} disabled={submitting} atLimit={selectionCount >= 50}
            onAuthFailure={guardAccess}
            onPin={(selected) => setPinned((previous) =>
              !previous.statement && countSelections(previous) < 50
                ? { ...previous, statement: selected } : previous)}
            onRemove={() => setPinned((previous) => ({ ...previous, statement: undefined }))}
          />

          <CreateEngagementWindow
            access={access} pinned={windowSample} disabled={submitting} atLimit={selectionCount >= 50}
            periodFrom={periodFrom} periodUntil={periodUntil} onAuthFailure={guardAccess}
            canPin={(samples) =>
              effectiveSelections(selections, samples).length
              + manualEvidence.length
              + prowlerEvidence.length
              + documents.length
              + Number(Boolean(statement))
              < 50}
            onPin={(sample) => setPinned((previous) => {
              const next = { ...previous, windowSample: sample };
              return previous.windowSample || countSelections(next) > 50 ? previous : next;
            })}
            onRemove={() => setPinned((previous) => ({ ...previous, windowSample: undefined }))}
          />

          {submitError && <Banner status="error" role="alert" title={submitError} />}

          <HStack gap={2} wrap="wrap">
            <Button
              type="submit"
              label="Create engagement"
              variant="primary"
              className="engagements-touch-action"
              isLoading={submitting}
              isDisabled={!canSubmit}
            />
            {!canSubmit && missing.length > 0 && (
              <Text type="supporting" color="secondary" role="status">
                {`Add ${missing.join(", ")} to create the engagement.`}
              </Text>
            )}
            <Button
              label="Cancel"
              variant="ghost"
              className="engagements-touch-action"
              isDisabled={submitting}
              onClick={onCancel}
            />
          </HStack>
        </VStack>
      </form>
    </VStack>
  );
}
