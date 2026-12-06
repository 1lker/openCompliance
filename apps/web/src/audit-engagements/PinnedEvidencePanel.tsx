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
import type { Ref } from "react";
import { formatBytes } from "../evidence-documents/transport";
import { useIsNarrow } from "../my-work/useIsNarrow";
import { type MemberViewer, useMemberPeople } from "../people/useMemberPeople";
import { DateText } from "../ui/DateText";
import { Fact } from "../ui/Fact";
import { Identifier } from "../ui/Identifier";
import { WrittenText } from "../ui/WrittenText";
import { CheckTimestamp } from "../WorkspaceOverview";
import { CheckResultBadge } from "../ui/status/CheckResultBadge";
import { CoveredBy } from "../check-exceptions/ExceptionCoverage";
import { LifecycleText } from "../ui/status/LifecycleText";
import { observationDetail } from "../evidence/observationDetail";
import { ObservationIdentifiers } from "../evidence/observationIdentifiers";
import { SelfReportedSubject } from "../evidence/CheckSourceFacts";
import { parsePinnedCheckEvidence } from "./helpers";
import { PinnedException } from "./PinnedException";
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
  headingRef,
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
  headingRef?: Ref<HTMLHeadingElement>;
}) {
  const people = useMemberPeople(viewer);
  const narrow = useIsNarrow();
  const factsOrientation = narrow ? "vertical" : "horizontal";

  if (isInvalidItem) {
    return (
      <EmptyState
        title="Selected item unavailable"
        description="The requested evidence item is not part of this engagement."
        headingLevel={3}
        isCompact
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
        <VStack as="section" gap={3} aria-labelledby="pinned-check-heading">
          <Heading level={2} id="pinned-check-heading" ref={headingRef} tabIndex={-1}>
            Pinned check receipt
          </Heading>
          <Identifier value={checkEvidence.evidenceRevisionDigest} label="evidence revision digest" />
          <Text as="p" className="oc-written-text oc-machine-text">
            {JSON.stringify(checkEvidence.evidence, null, 2)}
          </Text>
        </VStack>
      );
    }

    return (
      <VStack as="section" gap={4} aria-labelledby="pinned-check-heading">
        <VStack gap={2}>
          <HStack gap={2} wrap="wrap" vAlign="center">
            <Heading level={2} id="pinned-check-heading" ref={headingRef} tabIndex={-1}>
              {parsedCheck.title}
            </Heading>
            <CheckResultBadge result={parsedCheck.status} />
          </HStack>
          <Text as="p" color="secondary">{parsedCheck.description}</Text>
        </VStack>

        <MetadataList label={{ position: "top" }} orientation={factsOrientation}>
          {parsedCheck.selfReported ? (
            <SelfReportedSubject subject={parsedCheck.repository} source={parsedCheck.selfReported} />
          ) : (
            <MetadataListItem label="Repository">
              <Code size="inherit"><bdi>{parsedCheck.repository}</bdi></Code>
            </MetadataListItem>
          )}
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

        <VStack gap={1}>
          <Heading level={3}>Rule</Heading>
          <Text as="p">{parsedCheck.rule}</Text>
        </VStack>

        {checkEvidence.exception
          ? <PinnedException exception={checkEvidence.exception} />
          : checkEvidence.coveredBy && <CoveredBy covering={checkEvidence.coveredBy} linked={false} />}

        <VStack gap={2}>
          <Heading level={3}>Observations</Heading>
          {parsedCheck.observations.length > 0 ? (
            <List hasDividers edge="flush" listStyle="decimal">
              {parsedCheck.observations.map((observation) => (
                <ListItem
                  key={observation.id}
                  align="start"
                  label={<Text type="body">{observation.label}</Text>}
                  description={
                    <VStack gap={1}>
                      <Text type="supporting" color="secondary" className="oc-facts-line">
                        <Fact><CheckTimestamp value={observation.recordedAt} /></Fact>
                        <Fact><bdi>{observation.source}</bdi></Fact>
                      </Text>
                      <WrittenText>{observationDetail(observation.detail)}</WrittenText>
                    </VStack>
                  }
                />
              ))}
            </List>
          ) : (
            <Text as="p" color="secondary">No observations were recorded for this check.</Text>
          )}
        </VStack>

        <ObservationIdentifiers observations={parsedCheck.observations} title={<Heading level={3}>Details</Heading>} />
      </VStack>
    );
  }

  if (selection.kind === "report" && reportEvidence) {
    const { report } = reportEvidence;
    return (
      <VStack as="section" gap={4} aria-labelledby="pinned-report-heading">
        <HStack gap={2} wrap="wrap" vAlign="center">
          <Heading level={2} id="pinned-report-heading" ref={headingRef} tabIndex={-1}>
            External report · Revision {report.revisionNumber}
          </Heading>
          <LifecycleText kind="finding" state={report.outcome} />
        </HStack>

        <MetadataList label={{ position: "top" }} orientation={factsOrientation}>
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
              <Code size="inherit"><bdi>{report.documentReference}</bdi></Code>
            </MetadataListItem>
          )}
          <MetadataListItem label={report.file ? "Fingerprint" : "Document digest"}>
            <Identifier
              value={report.documentDigest}
              label={report.file ? "report fingerprint" : "document digest"}
            />
          </MetadataListItem>
        </MetadataList>

        <VStack gap={1}>
          <Heading level={3}>Summary</Heading>
          <WrittenText as="p">{report.summary}</WrittenText>
        </VStack>
      </VStack>
    );
  }

  return null;
}
