import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import type { ISODateString } from "@astryxdesign/core/Calendar";
import { DateInput } from "@astryxdesign/core/DateInput";
import { Divider } from "@astryxdesign/core/Divider";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { TextInput } from "@astryxdesign/core/TextInput";
import { VStack } from "@astryxdesign/core/VStack";
import { useCallback, useEffect, useMemo, useRef, useState, type FormEvent, type RefObject } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { AssignmentMemberSelector } from "../assignment-members/AssignmentMemberSelector";
import { CreateEngagementSelectionPicker } from "./CreateEngagementSelectionPicker";
import {
  canonicalizeSelections,
  isAuthError,
  isValidId,
  isValidIsoDate,
  isValidTitle,
  selectionMatches,
} from "./helpers";
import { createAuditEngagement } from "./transport";
import { EngagementApiError, type AuditEngagement, type AuditSelection } from "./types";
import { useCreateEngagementCandidates } from "./useCreateEngagementCandidates";
import { useStableRequestId } from "./useStableRequestId";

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
  const [selections, setSelections] = useState<AuditSelection[]>([]);

  const [submitting, setSubmitting] = useState(false);
  const [submitError, setSubmitError] = useState("");
  const submittingRef = useRef(false);

  useEffect(() => {
    headingRef.current?.focus();
  }, [headingRef]);

  const addSelection = useCallback((selection: AuditSelection) => {
    setSelections((prev) => {
      if (prev.some((entry) => selectionMatches(entry, selection)) || prev.length >= 50) return prev;
      return [...prev, selection];
    });
  }, []);

  const removeSelection = useCallback((selection: AuditSelection) => {
    setSelections((prev) => prev.filter((entry) => !selectionMatches(entry, selection)));
  }, []);

  const {
    signal,
    checkState,
    findingState,
    toggleCheckSelection,
    loadFindingReports,
    loadMoreFindings,
  } = useCreateEngagementCandidates({
    access,
    selections,
    onAddSelection: addSelection,
    onRemoveSelection: removeSelection,
    onAuthFailure,
  });

  const canonicalSelections = useMemo(() => canonicalizeSelections(selections), [selections]);
  const normalizedTitle = title.trim();
  const normalizedReviewer = reviewerMemberId.trim();
  const periodValid = isValidIsoDate(periodFrom) && isValidIsoDate(periodUntil) && periodFrom < periodUntil;
  const reviewerValid = isValidId(normalizedReviewer)
    && normalizedReviewer !== access.memberId
    && returnedReviewerIds.has(normalizedReviewer);
  const titleValid = isValidTitle(normalizedTitle);
  const canSubmit = titleValid
    && reviewerValid
    && periodValid
    && canonicalSelections.length >= 1
    && canonicalSelections.length <= 50;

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
      }),
    [access.memberId, access.workspaceId, canonicalSelections, normalizedReviewer, normalizedTitle, periodFrom, periodUntil],
  );
  const { getRequestId, rotateRequestId } = useStableRequestId(normalizedKey);

  async function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!signal || signal.aborted || submittingRef.current || !canSubmit) return;

    submittingRef.current = true;
    setSubmitting(true);
    setSubmitError("");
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
        },
        AbortSignal.any([signal, AbortSignal.timeout(10_000)]),
      );
      if (signal.aborted) return;
      // Retire committed request token and close form immediately before awaiting GET refresh.
      rotateRequestId();
      onCreated(created);
    } catch (error: unknown) {
      if (signal.aborted) return;
      if (isAuthError(error)) {
        onAuthFailure(error);
        return;
      }
      if (error instanceof EngagementApiError) {
        if (error.code === "request_id_reused") {
          rotateRequestId();
          setSubmitError("This request ID was already used for different parameters. Submit again to retry with a new request ID.");
        } else if (error.code === "selection_unavailable") {
          setSubmitError(
            "One or more selected check revisions or reports are outside the UTC period or unavailable in this workspace.",
          );
        } else if (error.status === 404) {
          setSubmitError("The reviewer member ID was not found as a reviewer in this workspace.");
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

      <form onSubmit={(event) => void handleSubmit(event)}>
        <VStack gap={4}>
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
            onAuthFailure={(error) => onAuthFailure(error?.status === 404 ? undefined : error)}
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
            selections={selections}
            canonicalSelections={canonicalSelections}
            checkState={checkState}
            findingState={findingState}
            submitting={submitting}
            onToggleCheck={(check) => void toggleCheckSelection(check)}
            onLoadFindingReports={(findingId, beforeRevision) => void loadFindingReports(findingId, beforeRevision)}
            onLoadMoreFindings={() => void loadMoreFindings()}
            onAddSelection={addSelection}
            onRemoveSelection={removeSelection}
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
