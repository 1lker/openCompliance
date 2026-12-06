import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Code } from "@astryxdesign/core/Code";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { Link } from "@astryxdesign/core/Link";
import { List, ListItem } from "@astryxdesign/core/List";
import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Spinner } from "@astryxdesign/core/Spinner";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { formatBytes } from "../evidence-documents/transport";
import { type MemberViewer, useMemberPeople } from "../people/useMemberPeople";
import { DateText } from "../ui/DateText";
import { Identifier } from "../ui/Identifier";
import { CheckTimestamp } from "../WorkspaceOverview";
import { CheckResultBadge } from "../ui/status/CheckResultBadge";
import { ExceptionStateText } from "../ui/status/ExceptionStateText";
import { CoveredBy } from "../check-exceptions/ExceptionCoverage";
import { ExceptionRecord } from "../check-exceptions/ExceptionGovernance";
import { LifecycleText } from "../ui/status/LifecycleText";
import { observationDetail } from "../evidence/observationDetail";
import { ObservationIdentifiers } from "../evidence/observationIdentifiers";
import { parsePinnedCheckEvidence } from "./helpers";
import type { AuditCheckEvidence, AuditReportEvidence, AuditSelection } from "./types";

export function PinnedEvidencePanel({
  engagementId,
  selection,
  checkEvidence,
  reportEvidence,
  loading,
  error,
  onRetry,
  onClearInvalid,
  isInvalidItem,
  viewer,
}: {
  engagementId: string;
  selection?: AuditSelection;
  checkEvidence?: AuditCheckEvidence;
  reportEvidence?: AuditReportEvidence;
  loading: boolean;
  error?: string;
  onRetry: () => void;
  onClearInvalid: () => void;
  isInvalidItem: boolean;
  viewer: MemberViewer;
}) {
  const people = useMemberPeople(viewer);
  if (isInvalidItem) {
    return (
      <EmptyState
        title="Selected item unavailable"
        description="The requested evidence item is not part of this engagement."
        headingLevel={4}
        actions={
          <Button label="Clear item selection" variant="secondary" onClick={onClearInvalid} />
        }
      />
    );
  }

  if (!selection) {
    return (
      <Text as="p" color="secondary">
        Select a pinned check revision or external report above to inspect it.
      </Text>
    );
  }

  if (loading) {
    return <Spinner label="Loading pinned evidence" />;
  }

  if (error) {
    return (
      <Banner
        status="error"
        role="alert"
        title={error}
        endContent={<Button label="Retry" onClick={onRetry} />}
      />
    );
  }

  if (selection.kind === "check" && checkEvidence) {
    const parsedCheck = parsePinnedCheckEvidence(checkEvidence.evidence);
    if (!parsedCheck) {
      return (
        <VStack gap={3} className="engagements-card-surface">
          <Heading level={4}>Pinned check receipt</Heading>
          <Identifier value={checkEvidence.evidenceRevisionDigest} label="evidence revision digest" />
          <pre className="engagements-raw-receipt">
            {JSON.stringify(checkEvidence.evidence, null, 2)}
          </pre>
        </VStack>
      );
    }

    return (
      <VStack gap={4} className="engagements-card-surface" aria-labelledby="pinned-check-heading">
        <VStack gap={2}>
          <Heading level={4} id="pinned-check-heading">{parsedCheck.title}</Heading>
          <HStack gap={2} wrap="wrap" vAlign="center">
            <CheckResultBadge result={parsedCheck.status} />
          </HStack>
          <Text as="p" color="secondary">{parsedCheck.description}</Text>
        </VStack>

        <div className="evidence-metadata-panel">
          <MetadataList label={{ position: "top" }} orientation="horizontal">
            <MetadataListItem label="Repository">
              <Code className="engagements-code"><bdi>{parsedCheck.repository}</bdi></Code>
            </MetadataListItem>
            <MetadataListItem label="Checked">
              <CheckTimestamp value={parsedCheck.checkedAt} />
            </MetadataListItem>
            <MetadataListItem label="Evidence revision">
              <Identifier value={checkEvidence.evidenceRevisionDigest} label="evidence revision digest" />
            </MetadataListItem>
            {checkEvidence.captureDigest && (
              <MetadataListItem label="Capture digest">
                <Identifier value={checkEvidence.captureDigest} label="capture digest" />
              </MetadataListItem>
            )}
          </MetadataList>
        </div>

        <VStack gap={1}>
          <Heading level={5}>Rule</Heading>
          <Text as="p">{parsedCheck.rule}</Text>
        </VStack>

        {checkEvidence.exception ? (
          <VStack as="section" gap={2} aria-labelledby="pinned-check-exception-heading">
            <HStack gap={2} wrap="wrap" vAlign="center">
              <Heading level={5} id="pinned-check-exception-heading">Exception</Heading>
              <ExceptionStateText state={checkEvidence.exception.state} proposedAt={checkEvidence.exception.proposedAt}
                expiresAt={checkEvidence.exception.expiresAt} />
            </HStack>
            <ExceptionRecord proposal={checkEvidence.exception} />
          </VStack>
        ) : checkEvidence.coveredBy && <CoveredBy covering={checkEvidence.coveredBy} linked={false} />}

        <VStack gap={2}>
          <Heading level={5}>Observations</Heading>
          {parsedCheck.observations.length > 0 ? (
            <List density="compact" hasDividers edge="flush" listStyle="decimal">
              {parsedCheck.observations.map((observation) => (
                <ListItem
                  key={observation.id}
                  label={<Text type="label" weight="semibold">{observation.label}</Text>}
                  description={
                    <VStack as="span" gap={1}>
                      <Text color="secondary">
                        <span className="engagements-pre">{observationDetail(observation.detail)}</span>
                      </Text>
                      <Text type="supporting" color="secondary">
                        <CheckTimestamp value={observation.recordedAt} />
                      </Text>
                      <Text type="supporting">
                        <Text type="supporting" weight="semibold">Source</Text>{" "}
                        <bdi>{observation.source}</bdi>
                      </Text>
                    </VStack>
                  }
                />
              ))}
            </List>
          ) : (
            <Text as="p" color="secondary">No observations were recorded for this check.</Text>
          )}
        </VStack>

        <ObservationIdentifiers observations={parsedCheck.observations} title={<Heading level={5}>Details</Heading>} />
      </VStack>
    );
  }

  if (selection.kind === "report" && reportEvidence) {
    const { report } = reportEvidence;
    return (
      <VStack gap={4} className="engagements-card-surface" aria-labelledby="pinned-report-heading">
        <VStack gap={2}>
          <HStack gap={2} wrap="wrap" vAlign="center">
            <Heading level={4} id="pinned-report-heading">
              External report · Revision {report.revisionNumber}
            </Heading>
            <LifecycleText kind="finding" state={report.outcome} />
          </HStack>
        </VStack>

        <div className="evidence-metadata-panel">
          <MetadataList label={{ position: "top" }} orientation="horizontal">
            <MetadataListItem label="Assessed on (UTC)">
              <DateText value={report.assessedOn} />
            </MetadataListItem>
            <MetadataListItem label="Recorded">
              <DateText value={report.recordedAt} withTime />
            </MetadataListItem>
            <MetadataListItem label="Recorded by">
              {people(report.recordedBy ?? report.recordedByMemberId)}
            </MetadataListItem>
            {report.file ? (
              <MetadataListItem label="Report file">
                <VStack gap={1}>
                  <Link
                    href={`/api/audit-engagements/${encodeURIComponent(engagementId)}/findings/${encodeURIComponent(report.findingId)}/reports/${encodeURIComponent(report.id)}/file`}
                    download
                  >
                    <bdi>{report.file.fileName}</bdi>
                  </Link>
                  <Text type="supporting" color="secondary" hasTabularNumbers>
                    {formatBytes(report.file.sizeBytes)} · Uploaded <DateText value={report.file.uploadedAt} />
                  </Text>
                </VStack>
              </MetadataListItem>
            ) : (
              <MetadataListItem label="Document reference">
                <Code className="engagements-code"><bdi>{report.documentReference}</bdi></Code>
              </MetadataListItem>
            )}
            <MetadataListItem label={report.file ? "Fingerprint" : "Document digest"}>
              <Identifier
                value={report.documentDigest}
                label={report.file ? "report fingerprint" : "document digest"}
              />
            </MetadataListItem>
          </MetadataList>
        </div>

        <VStack gap={1}>
          <Heading level={5}>Summary</Heading>
          <Text as="p" className="engagements-pre">{report.summary}</Text>
        </VStack>
      </VStack>
    );
  }

  return null;
}
