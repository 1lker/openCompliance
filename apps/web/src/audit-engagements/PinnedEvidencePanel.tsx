import { inlineCount } from "../i18n/auditEngagements";
import { testTitle } from "../i18n/testTitles";
import { Trans, useTranslation } from "react-i18next";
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
import { ReferenceText } from "../ui/ReferenceText";
import { PeekSkeleton } from "../ui/states/PageSkeleton";
import { CheckResultBadge } from "../ui/status/CheckResultBadge";
import { AuditLifecycleText } from "./AuditStatus";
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

export function RedactionDetailsBlock({ redaction }: { redaction: RedactionSummary }) {
  const { t: auditT } = useTranslation("audit-engagements");
  return (
    <Facts placement="stack" aria-label={auditT("redactedCopyDetails")}>
      <MetadataListItem label={auditT("redactedDigest")}>
        <Identifier value={redaction.redactedDigest} label={auditT("redactedDigest2")} />
      </MetadataListItem>
      <MetadataListItem label={auditT("originalDigest")}>
        <Identifier value={redaction.originalDigest} label={auditT("originalDigest2")} />
      </MetadataListItem>
      <MetadataListItem label={auditT("redactedFields")}>
        <Text>{redaction.redactedFields.join(", ")}</Text>
      </MetadataListItem>
      <MetadataListItem label={auditT("reason2")}>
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
  const { t: auditT } = useTranslation("audit-engagements");
  const people = useMemberPeople(viewer);

  if (isInvalidItem) {
    return (
      <EmptyState
        title={auditT("selectedItemUnavailable")}
        description={auditT("theRequestedEvidenceItemIsNotPartOfThis")}
        headingLevel={3}
        isCompact
        actions={
          <Button label={auditT("clearItemSelection")} variant="secondary" onClick={onClearInvalid} />
        }
      />
    );
  }

  if (!selection) {
    return (
      <Text as="p" color="secondary">{auditT("selectAPinnedCheckRevisionOrExternalReportAbove")}</Text>
    );
  }

  if (pinnedSelection?.withdrawnAt) {
    const withdrawnActor = withdrawnByPerson(pinnedSelection);
    const headingLabel = pinnedSelection.kind === "check" && pinnedSelection.title === "[Withdrawn]"
      ? auditT("withdrawnCheck")
      : pinnedSelectionLabel(pinnedSelection);
    const headingAlreadySaysWithdrawn = headingLabel === auditT("withdrawnCheck") || /^withdrawn\b/i.test(headingLabel);
    return (
      <ContentStack as="section" aria-labelledby="pinned-withdrawn-heading">
        <TightStack>
          <InlineRow>
            <Heading level={2} id="pinned-withdrawn-heading" ref={headingRef} tabIndex={-1}>
              {headingLabel}
            </Heading>
            {!headingAlreadySaysWithdrawn && <AuditLifecycleText kind="retention" state="withdrawn" />}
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
            <Text color="secondary">{auditT("reasonWithdrawnReason", { withdrawnReason: pinnedSelection.withdrawnReason })}</Text>
          )}
          <Text color="secondary">{auditT("reviewerAccessToThisRecordHasEndedEarlierExported")}</Text>
        </TightStack>
      </ContentStack>
    );
  }

  if (pinnedSelection?.kind === "check" && pinnedSelection.redactionMissing) {
    const headingLabel = pinnedSelection.title === "[Redacted]" ? auditT("restrictedCheck") : pinnedSelectionLabel(pinnedSelection);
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
          title={auditT("redactedCopyRequired")}
          description={auditT("thisEngagementRestrictsConnectorCheckReceiptsToRedactedCopies")}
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
              {pinnedSelectionLabel(pinnedSelection)}
            </Heading>
            <AuditLifecycleText kind="retention" state="tombstoned" />
          </InlineRow>
          {headerNavigation}
        </TightStack>
        <Text color="secondary"><Trans ns="audit-engagements" i18nKey="deletedReceipt" components={{ date: <DateText value={pinnedSelection.tombstonedAt} withTime /> }} />
        </Text>
        <Facts placement="page">
          <MetadataListItem label={auditT("evidenceRevision")}>
            <Identifier value={pinnedSelection.evidenceRevisionDigest} label={auditT("evidenceRevisionDigest")} />
          </MetadataListItem>
        </Facts>
      </ContentStack>
    );
  }

  if (loading) {
    return <PeekSkeleton label={auditT("loadingPinnedEvidence")} />;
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
                <Heading level={2} id="pinned-check-heading" ref={headingRef} tabIndex={-1}>{auditT("pinnedCheckReceipt")}</Heading>
                {isRedacted && <AuditLifecycleText kind="retention" state="redacted" />}
              </InlineRow>
              {headerActions && <Actions>{headerActions}</Actions>}
            </InlineRow>
            {headerNavigation}
          </TightStack>
          {redaction ? (
            <RedactionDetailsBlock redaction={redaction} />
          ) : (
            <Identifier value={checkEvidence.evidenceRevisionDigest} label={auditT("evidenceRevisionDigest")} />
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
                {testTitle(parsedCheck.title)}
              </Heading>
              <CheckResultBadge result={parsedCheck.status} />
              {isRedacted && <AuditLifecycleText kind="retention" state="redacted" />}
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
                  <>{auditT("awsAccount")}{" "}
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
            <MetadataListItem label={auditT("resource")}>
              <MachineText>
                <bdi>
                  <BreakAtSeparators value={parsedProwler.resourceId} />
                </bdi>
              </MachineText>
            </MetadataListItem>
            {parsedProwler.prowlerCheckId && (
              <MetadataListItem label={auditT("scannerCheck")}>
                <MachineText>
                  <bdi>
                    <BreakAtSeparators value={parsedProwler.prowlerCheckId} />
                  </bdi>
                </MachineText>
              </MetadataListItem>
            )}
            <MetadataListItem label={auditT("checked")}>
              <CheckTimestamp value={parsedCheck.checkedAt} />
            </MetadataListItem>
          </Facts>
        ) : (
          <Facts placement="strip">
            {parsedCheck.selfReported ? (
              <SelfReportedSubject subject={parsedCheck.repository} source={parsedCheck.selfReported} />
            ) : (
              <MetadataListItem label={auditT("repository")}>
                <Code size="inherit"><bdi>{parsedCheck.repository}</bdi></Code>
              </MetadataListItem>
            )}
            <MetadataListItem label={auditT("checked")}>
              <CheckTimestamp value={parsedCheck.checkedAt} />
            </MetadataListItem>
            <MetadataListItem label={auditT("evidenceRevision")}>
              <Identifier value={checkEvidence.evidenceRevisionDigest} label={auditT("evidenceRevisionDigest")} />
            </MetadataListItem>
            {checkEvidence.captureDigest && (
              <MetadataListItem label={auditT("captureDigest")}>
                <Identifier value={checkEvidence.captureDigest} label={auditT("captureDigest2")} />
              </MetadataListItem>
            )}
          </Facts>
        )}

        <Region title={auditT("rule")} level={3}>
          <ProseMeasure>
            <Text as="p">
              {parsedProwler ? <BreakAtSeparators value={parsedCheck.rule} /> : parsedCheck.rule}
            </Text>
          </ProseMeasure>
        </Region>

        {checkEvidence.exception
          ? <PinnedException exception={checkEvidence.exception} />
          : checkEvidence.coveredBy && <CoveredBy covering={checkEvidence.coveredBy} linked={false} />}

        <Region title={auditT("observations")} level={3}>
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
            <Text as="p" color="secondary">{auditT("noObservationsWereRecordedForThisCheck")}</Text>
          )}
        </Region>

        {parsedProwler ? (
          <Region title={auditT("details")} level={3}>
            <Facts placement="pane" aria-label={auditT("pinnedProwlerVerificationIdentifiers")}>
              <MetadataListItem label={auditT("evidenceRevision")}>
                <Identifier
                  value={checkEvidence.evidenceRevisionDigest}
                  label={auditT("evidenceRevisionFingerprint2")}
                />
              </MetadataListItem>
              {parsedProwler.sourceDigest && (
                <MetadataListItem label={auditT("sourceFingerprint")}>
                  <Identifier value={parsedProwler.sourceDigest} label={auditT("sourceFingerprint2")} />
                </MetadataListItem>
              )}
              <MetadataListItem label={auditT("check")}>
                <Identifier value={selection.checkId} label={auditT("checkID")} />
              </MetadataListItem>
              {checkEvidence.captureDigest && (
                <MetadataListItem label={auditT("captureDigest")}>
                  <Identifier value={checkEvidence.captureDigest} label={auditT("captureDigest2")} />
                </MetadataListItem>
              )}
              {observationIdentifierItems(parsedCheck.observations)}
            </Facts>
          </Region>
        ) : (
          <ObservationIdentifiers observations={parsedCheck.observations} title={auditT("details")} />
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
              <Heading level={2} id="pinned-report-heading" ref={headingRef} tabIndex={-1}>{auditT("reportRevisionLabel", { revision: inlineCount(report.revisionNumber) })}
              </Heading>
              <AuditLifecycleText kind="finding" state={report.outcome} />
            </InlineRow>
            {headerActions && <Actions>{headerActions}</Actions>}
          </InlineRow>
          {headerNavigation}
        </TightStack>

        <Facts placement="strip">
          <MetadataListItem label={auditT("assessedOnUTC")}>
            <DateText value={report.assessedOn} />
          </MetadataListItem>
          <MetadataListItem label={auditT("recorded")}>
            <DateText value={report.recordedAt} withTime />
          </MetadataListItem>
          <MetadataListItem label={auditT("recordedBy")}>
            {people(report.recordedBy ?? report.recordedByMemberId)}
          </MetadataListItem>
          {report.file ? (
            <MetadataListItem label={auditT("reportFile")}>
              <TightStack>
                <Link
                  href={`/api/audit-engagements/${encodeURIComponent(engagementId)}/findings/${encodeURIComponent(report.findingId)}/reports/${encodeURIComponent(report.id)}/file`}
                  download
                >
                  <bdi>{report.file.fileName}</bdi>
                </Link>
                <Text type="supporting" color="secondary" hasTabularNumbers>
                  {formatBytes(report.file.sizeBytes)} {auditT("uploaded2")} <DateText value={report.file.uploadedAt} />
                </Text>
              </TightStack>
            </MetadataListItem>
          ) : (
            <MetadataListItem label={auditT("documentReference")}>
              <ReferenceText
                value={report.documentReference}
                plain={<Code size="inherit"><bdi>{report.documentReference}</bdi></Code>}
              />
            </MetadataListItem>
          )}
          <MetadataListItem label={report.file ? auditT("fingerprint") : auditT("documentDigest")}>
            <Identifier
              value={report.documentDigest}
              label={report.file ? auditT("reportFingerprint") : auditT("documentDigest2")}
            />
          </MetadataListItem>
        </Facts>

        <Region title={auditT("summary")} level={3}>
          <ProseMeasure>
            <WrittenText as="p">{report.summary}</WrittenText>
          </ProseMeasure>
        </Region>
      </ContentStack>
    );
  }

  return null;
}
