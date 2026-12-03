import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Code } from "@astryxdesign/core/Code";
import { Divider } from "@astryxdesign/core/Divider";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { Icon } from "@astryxdesign/core/Icon";
import { List, ListItem } from "@astryxdesign/core/List";
import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Spinner } from "@astryxdesign/core/Spinner";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import type { Ref } from "react";
import MemberReference from "../people/MemberReference";
import { CheckTimestamp } from "../WorkspaceOverview";
import { ReportOutcomeBadge } from "./FindingsFeedback";
import { RecordReportForm, type RecordReportFormProps } from "./RecordReportForm";
import type { DetailState } from "./helpers";

export interface FindingDetailSheetProps {
  detailState: DetailState;
  isTester: boolean;
  currentMemberId: string;
  detailHeadingRef: Ref<HTMLHeadingElement>;
  loadingOlderReports: boolean;
  loadOlderReportsError: string;
  reportFormProps: RecordReportFormProps;
  onBackToFindings: () => void;
  onBackFromUnavailable: () => void;
  onRetryDetail: () => void;
  onLoadOlderReports: () => void;
}

/** Detail pane for a selected external finding, its dated report history, and tester submission form. */
export function FindingDetailSheet({
  detailState,
  isTester,
  currentMemberId,
  detailHeadingRef,
  loadingOlderReports,
  loadOlderReportsError,
  reportFormProps,
  onBackToFindings,
  onBackFromUnavailable,
  onRetryDetail,
  onLoadOlderReports,
}: FindingDetailSheetProps) {
  if (detailState.kind === "loading") {
    return (
      <VStack as="section" id="finding-detail" gap={3} hAlign="start" className="findings-detail-sheet">
        <Spinner label="Loading finding details" />
      </VStack>
    );
  }

  if (detailState.kind === "unavailable") {
    return (
      <VStack as="section" id="finding-detail" gap={3} className="findings-detail-sheet">
        <EmptyState
          title="Finding unavailable"
          description="This finding is not available in your current workspace scope."
          headingLevel={2}
          actions={
            <Button label="Back to findings" variant="secondary" onClick={onBackFromUnavailable} />
          }
        />
      </VStack>
    );
  }

  if (detailState.kind === "error") {
    return (
      <Banner
        status="error"
        role="alert"
        title={<Heading level={2}>Could not load finding details</Heading>}
        description="The finding and its report history could not be retrieved. Try again."
        endContent={<Button label="Retry" onClick={onRetryDetail} />}
      />
    );
  }

  if (detailState.kind !== "ready") {
    return null;
  }

  const { details } = detailState;

  return (
    <VStack
      as="article"
      id="finding-detail"
      aria-labelledby="selected-finding"
      gap={6}
      className="findings-detail-sheet"
    >
      <VStack as="header" gap={2}>
        <Heading level={2} id="selected-finding" tabIndex={-1} ref={detailHeadingRef}>
          {details.title}
        </Heading>
        <HStack gap={2} wrap="wrap" vAlign="center">
          {details.reports[0] ? (
            <ReportOutcomeBadge outcome={details.reports[0].outcome} />
          ) : (
            <HStack as="span" gap={1} vAlign="center">
              <Icon icon="clock" size="sm" />
              <Text type="label">Awaiting original report</Text>
            </HStack>
          )}
        </HStack>
        <Button
          label="Back to findings"
          variant="ghost"
          icon={<Icon icon="chevronLeft" />}
          className="findings-back-button"
          onClick={onBackToFindings}
        />
      </VStack>

      <div className="findings-metadata-panel">
        <MetadataList label={{ position: "top" }} orientation="horizontal">
          <MetadataListItem label="Assigned tester">
            <MemberReference memberId={details.testerMemberId} currentMemberId={currentMemberId} />
          </MetadataListItem>
          <MetadataListItem label="Remediation owner">
            <MemberReference memberId={details.remediationOwnerMemberId} currentMemberId={currentMemberId} />
          </MetadataListItem>
          <MetadataListItem label="Assigned by">
            <MemberReference memberId={details.createdByMemberId} currentMemberId={currentMemberId} />
          </MetadataListItem>
          <MetadataListItem label="Created">
            <CheckTimestamp value={details.createdAt} />
          </MetadataListItem>
        </MetadataList>
      </div>

      <VStack as="section" gap={2} aria-labelledby="finding-scope-heading">
        <Heading level={3} id="finding-scope-heading">Scope</Heading>
        <Text as="p">
          <span className="finding-prewrap">{details.scope}</span>
        </Text>
      </VStack>

      {isTester && (
        <>
          <Divider />
          <RecordReportForm {...reportFormProps} />
        </>
      )}

      <Divider />

      <VStack as="section" gap={3} aria-labelledby="report-history-heading">
        <HStack gap={2} justify="between" vAlign="center" wrap="wrap">
          <Heading level={3} id="report-history-heading">Report history</Heading>
          <Text type="supporting" color="secondary" hasTabularNumbers>
            {details.reports.length}{" "}
            {details.reports.length === 1 ? "revision loaded" : "revisions loaded"}
          </Text>
        </HStack>

        {details.reports.length === 0 ? (
          <Text as="p" color="secondary">
            {isTester
              ? "No reports recorded yet. Submit the original report above to begin the history."
              : "No reports recorded yet. Waiting for the assigned tester to record the original report."}
          </Text>
        ) : (
          <List density="balanced" hasDividers edge="flush">
            {details.reports.map((report) => (
              <ListItem
                key={report.id}
                align="start"
                label={
                  <HStack as="span" gap={2} wrap="wrap" vAlign="center">
                    <Text weight="semibold" hasTabularNumbers>
                      Revision {report.revisionNumber}
                    </Text>
                    <ReportOutcomeBadge outcome={report.outcome} />
                  </HStack>
                }
                description={
                  <VStack as="span" gap={2} className="findings-report-meta">
                    <Text as="span">
                      <span className="finding-prewrap">{report.summary}</span>
                    </Text>
                    <Text as="span" type="supporting" color="secondary" hasTabularNumbers>
                      Assessed{" "}
                      <time dateTime={report.assessedOn} className="finding-tabular-date">
                        {report.assessedOn}
                      </time>
                      {" · "}Recorded <CheckTimestamp value={report.recordedAt} />
                    </Text>
                    <Text as="span" type="supporting" color="secondary">
                      Recorder{" "}
                      <MemberReference memberId={report.recordedByMemberId} currentMemberId={currentMemberId} />
                    </Text>
                    <Text as="span" type="supporting" color="secondary">
                      Document reference{" "}
                      <Code size="inherit" color="secondary" className="finding-code-value">
                        <bdi>{report.documentReference}</bdi>
                      </Code>
                    </Text>
                    <Text as="span" type="supporting" color="secondary">
                      Document digest{" "}
                      <Code size="inherit" color="secondary" className="finding-code-value">
                        <bdi>{report.documentDigest}</bdi>
                      </Code>
                    </Text>
                    <Text as="span" type="supporting" color="secondary">
                      Report ID{" "}
                      <Code size="inherit" color="secondary" className="finding-code-value">
                        <bdi>{report.id}</bdi>
                      </Code>
                    </Text>
                  </VStack>
                }
              />
            ))}
          </List>
        )}

        {loadOlderReportsError && (
          <Text as="p" role="alert" type="supporting">
            <span className="workspace-action-error">{loadOlderReportsError}</span>
          </Text>
        )}

        {details.nextBeforeRevision != null && (
          <HStack gap={2} wrap="wrap">
            <Button
              label="Load older reports"
              variant="secondary"
              size="sm"
              isLoading={loadingOlderReports}
              isDisabled={loadingOlderReports}
              onClick={onLoadOlderReports}
            />
          </HStack>
        )}
      </VStack>
    </VStack>
  );
}
