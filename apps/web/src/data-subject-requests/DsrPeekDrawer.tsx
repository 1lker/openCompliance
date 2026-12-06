import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Divider } from "@astryxdesign/core/Divider";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Skeleton } from "@astryxdesign/core/Skeleton";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { useQuery } from "@tanstack/react-query";
import { useEffect } from "react";
import { ApiError, type WorkspaceAccess } from "../api";
import { DateText } from "../ui/DateText";
import { InfoDrawer } from "../ui/overlay/InfoDrawer";
import { Person } from "../ui/Person";
import { WrittenText } from "../ui/WrittenText";
import { DsrApiError, dsrKeys, getDataSubjectRequest } from "./api";
import {
  deadlineModifierNote,
  dsrDisplayTitle,
  formatRightTypes,
  intakeChannelLabel,
  isDsrClosed,
  processingRoleLabel,
} from "./format";
import {
  DsrArt19Text,
  DsrDeadlineText,
  DsrOutcomeText,
  DsrQueueStateText,
  DsrVerificationText,
} from "./DsrStatus";
import type { DataSubjectRequestSummary, DsrWorkflowSteps } from "./types";

function countCompletedSteps(steps: DsrWorkflowSteps): number {
  return [
    steps.intakeDone,
    steps.verificationDone,
    steps.assessmentDone,
    steps.executionDone,
    steps.deliveryDone,
  ].filter(Boolean).length;
}

function isEditableTarget(target: EventTarget | null): boolean {
  if (!(target instanceof HTMLElement)) return false;
  const tag = target.tagName;
  return tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT" || target.isContentEditable;
}

/**
 * DESIGN.md §1.3 (Peek anatomy): side panel previewing a data subject request over the register
 * using `InfoDrawer`, keeping the list mounted behind it and linking via `href` to the full record.
 */
export function DsrPeekDrawer({
  access,
  requestId,
  summary,
  detailHref,
  hasPrevious,
  hasNext,
  onPrevious,
  onNext,
  onClose,
  onAccessChange,
}: {
  access: WorkspaceAccess;
  requestId: string;
  summary: DataSubjectRequestSummary | null;
  detailHref: string;
  hasPrevious: boolean;
  hasNext: boolean;
  onPrevious: () => void;
  onNext: () => void;
  onClose: () => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const detailQuery = useQuery({
    queryKey: dsrKeys.detail(access, requestId),
    queryFn: ({ signal }) => getDataSubjectRequest(requestId, signal),
  });

  const failure = detailQuery.error;
  useEffect(() => {
    if (failure instanceof ApiError && (failure.status === 401 || failure.status === 403)) {
      onAccessChange(failure);
    }
  }, [failure, onAccessChange]);

  // DESIGN.md §1.5: J/K step through the register while a peek is open and focus is outside text inputs.
  useEffect(() => {
    function handleKeyDown(event: KeyboardEvent) {
      if (event.metaKey || event.ctrlKey || event.altKey || isEditableTarget(event.target)) return;
      if (event.key === "j" || event.key === "J") {
        if (hasNext) {
          event.preventDefault();
          onNext();
        }
      } else if (event.key === "k" || event.key === "K") {
        if (hasPrevious) {
          event.preventDefault();
          onPrevious();
        }
      }
    }
    window.addEventListener("keydown", handleKeyDown);
    return () => window.removeEventListener("keydown", handleKeyDown);
  }, [hasNext, hasPrevious, onNext, onPrevious]);

  const detail = detailQuery.data?.request ?? null;
  const record = detail ?? summary;
  const notFound = failure instanceof DsrApiError && (failure.status === 404 || failure.status === 400);
  const title = record ? dsrDisplayTitle(record) : "Data subject request";
  const subtitle = record ? `${record.requesterRef} · Data subject request` : "Data subject request";

  const footer = !notFound ? (
    <Button label="Open full record" variant="secondary" href={detailHref} />
  ) : undefined;

  return (
    <InfoDrawer title={title} subtitle={subtitle} isOpen onClose={onClose} footer={footer}>
      <VStack gap={4}>
        {(hasPrevious || hasNext) && (
          <HStack gap={2} justify="end" vAlign="center">
            <Button
              label="Previous"
              variant="ghost"
              size="sm"
              isDisabled={!hasPrevious}
              onClick={onPrevious}
            />
            <Button
              label="Next"
              variant="ghost"
              size="sm"
              isDisabled={!hasNext}
              onClick={onNext}
            />
          </HStack>
        )}

        {notFound ? (
          <EmptyState
            headingLevel={2}
            isCompact
            title="Request not found"
            description="It may not exist, or it may not be shared with you."
          />
        ) : !record && detailQuery.isPending ? (
          <VStack gap={3} role="status" aria-busy="true" aria-label="Loading request preview">
            <Skeleton width="60%" height="var(--spacing-5)" />
            <Skeleton width="100%" height="var(--spacing-12)" />
            <Skeleton width="90%" height="var(--spacing-8)" />
          </VStack>
        ) : !record ? (
          <Banner
            status="error"
            role="alert"
            title={<Heading level={2}>Could not load request</Heading>}
            description="Try loading this data subject request again."
            endContent={<Button label="Retry" variant="secondary" onClick={() => void detailQuery.refetch()} />}
          />
        ) : (
          <>
            <DsrQueueStateText state={record.queueState} clockPaused={record.clockPaused} />

            {detailQuery.isError && !notFound && (
              <Banner
                status="error"
                role="alert"
                title={<Heading level={2}>Could not load full details</Heading>}
                description="Showing the summary from the register."
                endContent={<Button label="Retry" variant="secondary" onClick={() => void detailQuery.refetch()} />}
              />
            )}

            <MetadataList label={{ position: "top" }}>
              <MetadataListItem label="Rights requested">
                <Text>{formatRightTypes(record.requestTypes, true)}</Text>
              </MetadataListItem>
              <MetadataListItem label="Statutory deadline">
                <VStack gap={0.5}>
                  <DsrDeadlineText request={record} />
                  {deadlineModifierNote(record) && (
                    <Text type="supporting" color="secondary">{deadlineModifierNote(record)}</Text>
                  )}
                </VStack>
              </MetadataListItem>
              <MetadataListItem label="Received">
                <Text>
                  <DateText value={record.receivedOn} /> · {intakeChannelLabel(record.intakeChannel)} ·{" "}
                  {processingRoleLabel(record.processingRole)}
                </Text>
              </MetadataListItem>
              <MetadataListItem label="Identity verification">
                <DsrVerificationText status={record.identityVerificationStatus} />
              </MetadataListItem>
              <MetadataListItem label="Owner">
                <Person person={record.owner} inline />
              </MetadataListItem>
              {isDsrClosed(record) && record.outcome ? (
                <MetadataListItem label="Outcome">
                  <DsrOutcomeText outcome={record.outcome} answeredLate={record.answeredLate} />
                </MetadataListItem>
              ) : record.art19Applicable ? (
                <MetadataListItem label="Art. 19 recipient notice">
                  <DsrArt19Text status={record.art19NoticeStatus} />
                </MetadataListItem>
              ) : null}
            </MetadataList>

            <Divider />

            <VStack gap={1}>
              <Heading level={3} accessibilityLevel={2}>Summary</Heading>
              <WrittenText>{record.summary}</WrittenText>
            </VStack>

            {detail && (
              <>
                <Divider />
                <VStack gap={1}>
                  <Heading level={3} accessibilityLevel={2}>Progress and privacy scope</Heading>
                  <Text type="body" hasTabularNumbers>
                    {`${countCompletedSteps(detail.steps)} of 5 workflow steps completed · ${detail.affectedSystems.length === 1 ? "1 affected system" : `${detail.affectedSystems.length} affected systems`}`}
                  </Text>
                  <Text type="supporting" color="secondary">
                    {detail.anonymisedAt
                      ? "Identifying requester details have been anonymised; the deadline audit trail is retained."
                      : detailQuery.data?.canReadRequesterDetails
                        ? "Open the full record to inspect restricted requester details, manage the clock, and record actions."
                        : "Identifying requester details are restricted to members with privacy access."}
                  </Text>
                </VStack>
              </>
            )}
          </>
        )}
      </VStack>
    </InfoDrawer>
  );
}
