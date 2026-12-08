import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Heading } from "@astryxdesign/core/Heading";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { useQuery } from "@tanstack/react-query";
import { useEffect } from "react";
import { ApiError, type WorkspaceAccess } from "../api";
import { DateText } from "../ui/DateText";
import { ContentStack, Facts, ItemLines } from "../ui/layout";
import { PeekBlock } from "../ui/overlay/PeekBlock";
import { PeekPanel } from "../ui/overlay/PeekPanel";
import { Person } from "../ui/Person";
import { PeekSkeleton } from "../ui/states/PageSkeleton";
import { WrittenText } from "../ui/WrittenText";
import { DsrApiError, dsrKeys, getDataSubjectRequest } from "./api";
import {
  DsrArt19Text,
  DsrDeadlineText,
  DsrOutcomeText,
  DsrQueueStateText,
  DsrVerificationText,
} from "./DsrStatus";
import {
  deadlineModifierNote,
  dsrDisplayTitle,
  formatRightTypes,
  intakeChannelLabel,
  isDsrClosed,
  processingRoleLabel,
} from "./format";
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

/**
 * DESIGN.md §1.3 / Astryx `incident-console` side inspector: non-modal side peek over the register
 * built on shared `PeekPanel` (`hasScrim={false}`, header `Previous`/`Next` icon buttons with
 * `K`/`J` shortcuts, start-aligned `MetadataList` facts, and full-record link in the footer).
 */
export function DsrPeekDrawer({
  access,
  requestId,
  summary,
  detailHref,
  hasNavigation,
  onPrevious,
  onNext,
  onClose,
  onAccessChange,
}: {
  access: WorkspaceAccess;
  requestId: string;
  summary: DataSubjectRequestSummary | null;
  detailHref: string;
  hasNavigation?: boolean;
  onPrevious?: () => void;
  onNext?: () => void;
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

  const detail = detailQuery.data?.request ?? null;
  const record = detail ?? summary;
  const notFound = failure instanceof DsrApiError && (failure.status === 404 || failure.status === 400);
  const title = record ? dsrDisplayTitle(record) : "Data subject request";
  const subtitle = record ? `${record.requesterRef} · Data subject request` : "Data subject request";

  const footer = !notFound ? (
    <Button label="Open full record" variant="secondary" href={detailHref} />
  ) : undefined;

  return (
    <PeekPanel
      title={title}
      subtitle={subtitle}
      isOpen
      focusKey={requestId}
      onClose={onClose}
      hasNavigation={hasNavigation}
      onPrevious={onPrevious}
      onNext={onNext}
      footer={footer}
    >
      {notFound ? (
        <EmptyState
          headingLevel={2}
          isCompact
          title="Request not found"
          description="It may not exist, or it may not be shared with you."
        />
      ) : !record && detailQuery.isPending ? (
        <PeekSkeleton label="Loading request preview" />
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
          <ContentStack>
            <DsrQueueStateText state={record.queueState} clockPaused={record.clockPaused} />

            {detailQuery.isError && !notFound && (
              <Banner
                status="warning"
                role="status"
                title={<Heading level={2}>Could not load full details</Heading>}
                description="Showing the summary from the register."
                endContent={<Button label="Retry" variant="secondary" onClick={() => void detailQuery.refetch()} />}
              />
            )}

            <Facts placement="peek">
              <MetadataListItem label="Rights requested">
                <Text>{formatRightTypes(record.requestTypes, true)}</Text>
              </MetadataListItem>
              <MetadataListItem label="Statutory deadline">
                <ItemLines>
                  <DsrDeadlineText request={record} />
                  {deadlineModifierNote(record) && (
                    <Text type="supporting" color="secondary">{deadlineModifierNote(record)}</Text>
                  )}
                </ItemLines>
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
            </Facts>
          </ContentStack>

          <PeekBlock title="Summary">
            <WrittenText>{record.summary}</WrittenText>
          </PeekBlock>

          {detail && (
            <PeekBlock title="Progress and privacy scope">
              <Text hasTabularNumbers>
                {`${countCompletedSteps(detail.steps)} of 5 workflow steps completed · ${detail.affectedSystems.length === 1 ? "1 affected system" : `${detail.affectedSystems.length} affected systems`}`}
              </Text>
              <Text color="secondary">
                {detail.anonymisedAt
                  ? "Identifying requester details have been anonymised; the deadline audit trail is retained."
                  : detailQuery.data?.canReadRequesterDetails
                    ? "Open the full record to inspect restricted requester details, manage the clock, and record actions."
                    : "Identifying requester details are restricted to members with privacy access."}
              </Text>
            </PeekBlock>
          )}
        </>
      )}
    </PeekPanel>
  );
}
