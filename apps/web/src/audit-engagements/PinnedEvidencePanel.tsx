import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Code } from "@astryxdesign/core/Code";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Heading } from "@astryxdesign/core/Heading";
import { Link } from "@astryxdesign/core/Link";
import { ListItem } from "@astryxdesign/core/List";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Spinner } from "@astryxdesign/core/Spinner";
import { Text } from "@astryxdesign/core/Text";
import type { Ref } from "react";
import { parsePinnedProwlerCheck } from "../controls/prowlerEvidenceTransport";
import { formatBytes } from "../evidence-documents/transport";
import { type MemberViewer, useMemberPeople } from "../people/useMemberPeople";
import { BreakAtSeparators } from "../ui/BreakAtSeparators";
import { DateText } from "../ui/DateText";
import { Identifier } from "../ui/Identifier";
import { ContentStack, Facts, InlineFacts, InlineRow, MachineText, Rows, TightStack } from "../ui/layout";
import { WrittenText } from "../ui/WrittenText";
import { CheckTimestamp } from "../WorkspaceOverview";
import { CheckResultBadge } from "../ui/status/CheckResultBadge";
import { CoveredBy } from "../check-exceptions/ExceptionCoverage";
import { LifecycleText } from "../ui/status/LifecycleText";
import { observationDetail } from "../evidence/observationDetail";
import { observationIdentifierItems, ObservationIdentifiers } from "../evidence/observationIdentifiers";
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
        <ContentStack as="section" aria-labelledby="pinned-check-heading">
          <Heading level={2} id="pinned-check-heading" ref={headingRef} tabIndex={-1}>
            Pinned check receipt
          </Heading>
          <Identifier value={checkEvidence.evidenceRevisionDigest} label="evidence revision digest" />
          <WrittenText as="p">
            <MachineText>{JSON.stringify(checkEvidence.evidence, null, 2)}</MachineText>
          </WrittenText>
        </ContentStack>
      );
    }

    const parsedProwler = selection.checkId.startsWith("prowler-")
      ? parsePinnedProwlerCheck(parsedCheck)
      : null;

    return (
      <ContentStack as="section" aria-labelledby="pinned-check-heading">
        <TightStack>
          <InlineRow>
            <Heading level={2} id="pinned-check-heading" ref={headingRef} tabIndex={-1}>
              {parsedCheck.title}
            </Heading>
            <CheckResultBadge result={parsedCheck.status} />
          </InlineRow>
          <Text as="p" color="secondary">{parsedCheck.description}</Text>
          {parsedProwler && (
            <InlineFacts
              items={[
                parsedProwler.scannerVersion ? `Prowler ${parsedProwler.scannerVersion}` : undefined,
                parsedProwler.accountId ? (
                  <>
                    AWS account{" "}
                    <MachineText type="supporting">
                      <bdi>{parsedProwler.accountId}</bdi>
                    </MachineText>
                  </>
                ) : undefined,
                parsedProwler.region && parsedProwler.service
                  ? `${parsedProwler.region} (${parsedProwler.service})`
                  : parsedProwler.region ?? parsedProwler.service,
              ]}
            />
          )}
        </TightStack>

        {parsedProwler ? (
          <Facts placement="page">
            <MetadataListItem label="Resource">
              <MachineText>
                <bdi>
                  <BreakAtSeparators value={parsedProwler.resourceId} />
                </bdi>
              </MachineText>
            </MetadataListItem>
            {parsedProwler.prowlerCheckId && (
              <MetadataListItem label="Scanner check">
                <MachineText>
                  <bdi>
                    <BreakAtSeparators value={parsedProwler.prowlerCheckId} />
                  </bdi>
                </MachineText>
              </MetadataListItem>
            )}
            <MetadataListItem label="Checked">
              <CheckTimestamp value={parsedCheck.checkedAt} />
            </MetadataListItem>
          </Facts>
        ) : (
          <Facts placement="page">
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
          </Facts>
        )}

        <TightStack>
          <Heading level={3}>Rule</Heading>
          <Text as="p">
            {parsedProwler ? <BreakAtSeparators value={parsedCheck.rule} /> : parsedCheck.rule}
          </Text>
        </TightStack>

        {checkEvidence.exception
          ? <PinnedException exception={checkEvidence.exception} />
          : checkEvidence.coveredBy && <CoveredBy covering={checkEvidence.coveredBy} linked={false} />}

        <ContentStack>
          <Heading level={3}>Observations</Heading>
          {parsedCheck.observations.length > 0 ? (
            <Rows listStyle="decimal">
              {parsedCheck.observations.map((observation) => (
                <ListItem
                  key={observation.id}
                  align="start"
                  label={<Text>{observation.label}</Text>}
                  description={
                    <TightStack>
                      <InlineFacts
                        items={[
                          <CheckTimestamp value={observation.recordedAt} />,
                          <bdi>{observation.source}</bdi>,
                        ]}
                      />
                      <WrittenText>{observationDetail(observation.detail)}</WrittenText>
                    </TightStack>
                  }
                />
              ))}
            </Rows>
          ) : (
            <Text as="p" color="secondary">No observations were recorded for this check.</Text>
          )}
        </ContentStack>

        {parsedProwler ? (
          <TightStack>
            <Heading level={3}>Details</Heading>
            <Facts placement="page" aria-label="Pinned Prowler verification identifiers">
              <MetadataListItem label="Evidence revision">
                <Identifier
                  value={checkEvidence.evidenceRevisionDigest}
                  label="evidence revision fingerprint"
                />
              </MetadataListItem>
              {parsedProwler.sourceDigest && (
                <MetadataListItem label="Source fingerprint">
                  <Identifier value={parsedProwler.sourceDigest} label="source fingerprint" />
                </MetadataListItem>
              )}
              <MetadataListItem label="Check">
                <Identifier value={selection.checkId} label="check ID" />
              </MetadataListItem>
              {checkEvidence.captureDigest && (
                <MetadataListItem label="Capture digest">
                  <Identifier value={checkEvidence.captureDigest} label="capture digest" />
                </MetadataListItem>
              )}
              {observationIdentifierItems(parsedCheck.observations)}
            </Facts>
          </TightStack>
        ) : (
          <ObservationIdentifiers observations={parsedCheck.observations} title={<Heading level={3}>Details</Heading>} />
        )}
      </ContentStack>
    );
  }

  if (selection.kind === "report" && reportEvidence) {
    const { report } = reportEvidence;
    return (
      <ContentStack as="section" aria-labelledby="pinned-report-heading">
        <InlineRow>
          <Heading level={2} id="pinned-report-heading" ref={headingRef} tabIndex={-1}>
            External report · Revision {report.revisionNumber}
          </Heading>
          <LifecycleText kind="finding" state={report.outcome} />
        </InlineRow>

        <Facts placement="page">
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
              <TightStack>
                <Link
                  href={`/api/audit-engagements/${encodeURIComponent(engagementId)}/findings/${encodeURIComponent(report.findingId)}/reports/${encodeURIComponent(report.id)}/file`}
                  download
                >
                  <bdi>{report.file.fileName}</bdi>
                </Link>
                <Text type="supporting" color="secondary" hasTabularNumbers>
                  {formatBytes(report.file.sizeBytes)} · Uploaded <DateText value={report.file.uploadedAt} />
                </Text>
              </TightStack>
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
        </Facts>

        <TightStack>
          <Heading level={3}>Summary</Heading>
          <WrittenText as="p">{report.summary}</WrittenText>
        </TightStack>
      </ContentStack>
    );
  }

  return null;
}
