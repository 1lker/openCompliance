import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Code } from "@astryxdesign/core/Code";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Heading } from "@astryxdesign/core/Heading";
import { Link } from "@astryxdesign/core/Link";
import { ListItem } from "@astryxdesign/core/List";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import type { ReactNode, Ref } from "react";
import { CoveredBy } from "../check-exceptions/ExceptionCoverage";
import { parsePinnedProwlerCheck } from "../controls/prowlerEvidenceTransport";
import { SelfReportedSubject } from "../evidence/CheckSourceFacts";
import { observationDetail } from "../evidence/observationDetail";
import { observationIdentifierItems, ObservationIdentifiers } from "../evidence/observationIdentifiers";
import { formatBytes } from "../evidence-documents/transport";
import { type MemberViewer, useMemberPeople } from "../people/useMemberPeople";
import { BreakAtSeparators } from "../ui/BreakAtSeparators";
import { DateText } from "../ui/DateText";
import { Identifier } from "../ui/Identifier";
import { Actions, ContentStack, Facts, InlineFacts, InlineRow, MachineText, PageFailure, ProseMeasure, Region, Rows, TightStack } from "../ui/layout";
import { personName, personStatus } from "../ui/Person";
import { PeekSkeleton } from "../ui/states/PageSkeleton";
import { CheckResultBadge } from "../ui/status/CheckResultBadge";
import { LifecycleText } from "../ui/status/LifecycleText";
import { WrittenText } from "../ui/WrittenText";
import { CheckTimestamp } from "../WorkspaceOverview";
import { parsePinnedCheckEvidence, pinnedSelectionLabel, withdrawnByPerson } from "./helpers";
import { PinnedException } from "./PinnedException";
import type {
  AuditCheckEvidence,
  AuditReportEvidence,
  AuditSelection,
  PinnedSelection,
  RedactionSummary,
} from "./types";

function RedactionDetailsBlock({ redaction }: { redaction: RedactionSummary }) {
  return (
    <Facts placement="stack" aria-label="Redacted copy details">
      <MetadataListItem label="Redacted digest">
        <Identifier value={redaction.redactedDigest} label="redacted digest" />
      </MetadataListItem>
      <MetadataListItem label="Original digest">
        <Identifier value={redaction.originalDigest} label="original digest" />
      </MetadataListItem>
      <MetadataListItem label="Redacted fields">
        <Text>{redaction.redactedFields.join(", ")}</Text>
      </MetadataListItem>
      <MetadataListItem label="Reason">
        <Text>{redaction.reason}</Text>
      </MetadataListItem>
    </Facts>
  );
}

export function PinnedEvidencePanel({
  engagementId,
  selection,
  pinnedSelection,
  checkEvidence,
  reportEvidence,
  loading,
  error,
  onRetry,
  onClearInvalid,
  isInvalidItem,
  viewer,
  headingRef,
  headerNavigation,
  headerActions,
}: {
  engagementId: string;
  selection?: AuditSelection;
  pinnedSelection?: PinnedSelection;
  checkEvidence?: AuditCheckEvidence;
  reportEvidence?: AuditReportEvidence;
  loading: boolean;
  error?: string;
  onRetry: () => void;
  onClearInvalid: () => void;
  isInvalidItem: boolean;
  viewer: MemberViewer;
  headingRef?: Ref<HTMLHeadingElement>;
  headerNavigation?: ReactNode;
  headerActions?: ReactNode;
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

  if (pinnedSelection?.withdrawnAt) {
    const withdrawnActor = withdrawnByPerson(pinnedSelection);
    const headingLabel = pinnedSelection.kind === "check" && pinnedSelection.title === "[Withdrawn]"
      ? "Withdrawn check"
      : pinnedSelectionLabel(pinnedSelection);
    const headingAlreadySaysWithdrawn = /^withdrawn\b/i.test(headingLabel);
    return (
      <ContentStack as="section" aria-labelledby="pinned-withdrawn-heading">
        <TightStack>
          <InlineRow>
            <Heading level={2} id="pinned-withdrawn-heading" ref={headingRef} tabIndex={-1}>
              {headingLabel}
            </Heading>
            {!headingAlreadySaysWithdrawn && <LifecycleText kind="retention" state="withdrawn" />}
          </InlineRow>
          {headerNavigation}
          <InlineFacts
            items={[
              withdrawnActor ? <bdi key="actor">{personName(withdrawnActor)}</bdi> : false,
              withdrawnActor ? personStatus(withdrawnActor) : false,
              <DateText key="date" value={pinnedSelection.withdrawnAt} withTime />,
            ]}
          />
          {pinnedSelection.withdrawnReason && (
            <Text color="secondary">Reason: {pinnedSelection.withdrawnReason}</Text>
          )}
          <Text color="secondary">
            Reviewer access to this record has ended. Earlier exported handoff history remains immutable.
          </Text>
        </TightStack>
      </ContentStack>
    );
  }

  if (pinnedSelection?.kind === "check" && pinnedSelection.redactionMissing) {
    const headingLabel = pinnedSelection.title === "[Redacted]" ? "Restricted check" : pinnedSelection.title;
    return (
      <ContentStack as="section" aria-labelledby="pinned-redaction-missing-heading">
        <TightStack>
          <Heading level={2} id="pinned-redaction-missing-heading" ref={headingRef} tabIndex={-1}>
            {headingLabel}
          </Heading>
          {headerNavigation}
        </TightStack>
        <Banner
          status="warning"
          title="Redacted copy required"
          description="This engagement restricts connector check receipts to redacted copies. A redacted copy has not yet been prepared for this check."
        />
      </ContentStack>
    );
  }

  if (pinnedSelection?.kind === "check" && pinnedSelection.tombstonedAt && !pinnedSelection.redacted) {
    return (
      <ContentStack as="section" aria-labelledby="pinned-tombstoned-heading">
        <TightStack>
          <InlineRow>
            <Heading level={2} id="pinned-tombstoned-heading" ref={headingRef} tabIndex={-1}>
              {pinnedSelection.title}
            </Heading>
            <LifecycleText kind="retention" state="tombstoned" />
          </InlineRow>
          {headerNavigation}
        </TightStack>
        <Text color="secondary">
          The original receipt was deleted under retention on <DateText value={pinnedSelection.tombstonedAt} withTime />.
          Its immutable revision digest remains recorded below.
        </Text>
        <Facts placement="page">
          <MetadataListItem label="Evidence revision">
            <Identifier value={pinnedSelection.evidenceRevisionDigest} label="evidence revision digest" />
          </MetadataListItem>
        </Facts>
      </ContentStack>
    );
  }

  if (loading) {
    return <PeekSkeleton label="Loading pinned evidence" />;
  }

  if (error) {
    return (
      <PageFailure
        kind="load"
        title={error}
        onRetry={onRetry}
      />
    );
  }

  if (selection.kind === "check" && checkEvidence) {
    const redaction = checkEvidence.redacted ? checkEvidence.redaction : null;
    const parsedCheck = parsePinnedCheckEvidence(checkEvidence.evidence);
    const isRedacted = Boolean(checkEvidence.redacted || redaction);
    if (!parsedCheck) {
      return (
        <ContentStack as="section" aria-labelledby="pinned-check-heading">
          <TightStack>
            <InlineRow justify="between" vAlign="center">
              <InlineRow>
                <Heading level={2} id="pinned-check-heading" ref={headingRef} tabIndex={-1}>
                  Pinned check receipt
                </Heading>
                {isRedacted && <LifecycleText kind="retention" state="redacted" />}
              </InlineRow>
              {headerActions && <Actions>{headerActions}</Actions>}
            </InlineRow>
            {headerNavigation}
          </TightStack>
          {redaction ? (
            <RedactionDetailsBlock redaction={redaction} />
          ) : (
            <Identifier value={checkEvidence.evidenceRevisionDigest} label="evidence revision digest" />
          )}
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
          <InlineRow justify="between" vAlign="center">
            <InlineRow>
              <Heading level={2} id="pinned-check-heading" ref={headingRef} tabIndex={-1}>
                {parsedCheck.title}
              </Heading>
              <CheckResultBadge result={parsedCheck.status} />
              {isRedacted && <LifecycleText kind="retention" state="redacted" />}
            </InlineRow>
            {headerActions && <Actions>{headerActions}</Actions>}
          </InlineRow>
          {headerNavigation}
          <ProseMeasure>
            <Text as="p" color="secondary">{parsedCheck.description}</Text>
          </ProseMeasure>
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

        {redaction && <RedactionDetailsBlock redaction={redaction} />}

        {parsedProwler ? (
          <Facts placement="strip">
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
          <Facts placement="strip">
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

        <Region title="Rule" level={3}>
          <ProseMeasure>
            <Text as="p">
              {parsedProwler ? <BreakAtSeparators value={parsedCheck.rule} /> : parsedCheck.rule}
            </Text>
          </ProseMeasure>
        </Region>

        {checkEvidence.exception
          ? <PinnedException exception={checkEvidence.exception} />
          : checkEvidence.coveredBy && <CoveredBy covering={checkEvidence.coveredBy} linked={false} />}

        <Region title="Observations" level={3}>
          {parsedCheck.observations.length > 0 ? (
            <ProseMeasure>
              <Rows listStyle="decimal">
                {parsedCheck.observations.map((observation, index) => (
                  <ListItem
                    key={`${observation.id}-${index}`}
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
            </ProseMeasure>
          ) : (
            <Text as="p" color="secondary">No observations were recorded for this check.</Text>
          )}
        </Region>

        {parsedProwler ? (
          <Region title="Details" level={3}>
            <Facts placement="pane" aria-label="Pinned Prowler verification identifiers">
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
          </Region>
        ) : (
          <ObservationIdentifiers observations={parsedCheck.observations} title="Details" />
        )}
      </ContentStack>
    );
  }

  if (selection.kind === "report" && reportEvidence) {
    const { report } = reportEvidence;
    return (
      <ContentStack as="section" aria-labelledby="pinned-report-heading">
        <TightStack>
          <InlineRow justify="between" vAlign="center">
            <InlineRow>
              <Heading level={2} id="pinned-report-heading" ref={headingRef} tabIndex={-1}>
                External report · Revision {report.revisionNumber}
              </Heading>
              <LifecycleText kind="finding" state={report.outcome} />
            </InlineRow>
            {headerActions && <Actions>{headerActions}</Actions>}
          </InlineRow>
          {headerNavigation}
        </TightStack>

        <Facts placement="strip">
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

        <Region title="Summary" level={3}>
          <ProseMeasure>
            <WrittenText as="p">{report.summary}</WrittenText>
          </ProseMeasure>
        </Region>
      </ContentStack>
    );
  }

  return null;
}
