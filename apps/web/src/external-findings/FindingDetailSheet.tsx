import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Code } from "@astryxdesign/core/Code";
import { Divider } from "@astryxdesign/core/Divider";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { Icon } from "@astryxdesign/core/Icon";
import { Link } from "@astryxdesign/core/Link";
import { List, ListItem } from "@astryxdesign/core/List";
import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Spinner } from "@astryxdesign/core/Spinner";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import type { Ref } from "react";
import { DigestValue } from "../evidence-documents/DigestValue";
import { ReferenceOnly } from "../evidence-documents/ReferenceOnly";
import { formatBytes } from "../evidence-documents/transport";
import { useMemberPeople } from "../people/useMemberPeople";
import { DateText } from "../ui/DateText";
import { Identifier } from "../ui/Identifier";
import { CheckTimestamp } from "../WorkspaceOverview";
import { ReportOutcomeBadge } from "./FindingsFeedback";
import { RecordReportDrawer, type RecordReportDrawerProps } from "./RecordReportDrawer";
import type { DetailState } from "./helpers";
import { reportFileHref, type Report } from "./transport";

/** The report's stored file, or the custodian reference when the report stayed with the custodian. */
function ReportDocument({ report }: { report: Report }) {
  const { file } = report;
  if (!file) {
    return (
      <VStack as="span" gap={1}>
        <ReferenceOnly />
        <Text as="span" type="supporting" color="secondary">
          Custodian reference{" "}
          <Code size="inherit" color="secondary" className="finding-code-value">
            <bdi>{report.documentReference}</bdi>
          </Code>
        </Text>
        <HStack as="span" gap={2} vAlign="center" wrap="wrap">
          <Text as="span" type="supporting" color="secondary">SHA-256 digest</Text>
          <DigestValue digest={report.documentDigest} />
        </HStack>
      </VStack>
    );
  }
  return (
    <VStack as="span" gap={1}>
      <Link href={reportFileHref(report.findingId, report.id)} download>
        <bdi>{file.fileName}</bdi>
      </Link>
      <Text as="span" type="supporting" color="secondary" hasTabularNumbers>
        {formatBytes(file.sizeBytes)} · Uploaded <DateText value={file.uploadedAt} />
      </Text>
      <HStack as="span" gap={2} vAlign="center" wrap="wrap">
        <Text as="span" type="supporting" color="secondary">Fingerprint</Text>
        <Identifier value={file.digest} label="report fingerprint" />
      </HStack>
    </VStack>
  );
}

export interface FindingDetailSheetProps {
  detailState: DetailState;
  isTester: boolean;
  currentMemberId: string;
  detailHeadingRef: Ref<HTMLHeadingElement>;
  loadingOlderReports: boolean;
  loadOlderReportsError: string;
  reportFormProps: RecordReportDrawerProps;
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
  const people = useMemberPeople(currentMemberId);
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
        <HStack gap={2} justify="between" vAlign="start" wrap="wrap">
          <Heading level={2} id="selected-finding" tabIndex={-1} ref={detailHeadingRef}>
            {details.title}
          </Heading>
          {isTester && (
            <Button
              label={reportFormProps.isRetest ? "Record retest" : "Record original report"}
              variant="primary"
              onClick={() => reportFormProps.onOpenChange(true)}
            />
          )}
        </HStack>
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
            {people(details.testerMemberId)}
          </MetadataListItem>
          <MetadataListItem label="Remediation owner">
            {people(details.remediationOwnerMemberId)}
          </MetadataListItem>
          <MetadataListItem label="Assigned by">
            {people(details.createdByMemberId)}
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

      {isTester && <RecordReportDrawer {...reportFormProps} />}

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
              ? "No reports recorded yet. Record the original report to begin the history."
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
                    <HStack as="span" gap={2} vAlign="center" wrap="wrap">
                      <Text as="span" type="supporting" color="secondary">Recorded by</Text>
                      {people(report.recordedByMemberId)}
                    </HStack>
                    <ReportDocument report={report} />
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
