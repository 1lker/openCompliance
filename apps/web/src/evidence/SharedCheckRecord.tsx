import { Trans, useTranslation } from "react-i18next";
import { Button } from "@astryxdesign/core/Button";
import { Icon } from "@astryxdesign/core/Icon";
import { IconButton } from "@astryxdesign/core/IconButton";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import type { ReactNode, Ref } from "react";
import { decodeCheckSource, decodeFinding, type Check } from "../api";
import { AuditLifecycleText } from "../audit-engagements/AuditStatus";
import { FollowUpTurnStateText } from "../audit-engagements/FollowUpThreadPanel";
import {
  engagementHref,
  isReviewerInspectableSelection,
  parsePinnedCheckEvidence,
  pinnedSelectionLabel,
  withdrawnByPerson,
} from "../audit-engagements/helpers";
import { RedactionDetailsBlock } from "../audit-engagements/PinnedEvidencePanel";
import { PinnedException } from "../audit-engagements/PinnedException";
import type { FeedbackDrawerKind } from "../audit-engagements/ReviewerFeedbackForms";
import { pinnedCheckEngagementHref } from "../audit-engagements/reviewerRunLinks";
import type { AuditCheckEvidence } from "../audit-engagements/types";
import { CoveredBy } from "../check-exceptions/ExceptionCoverage";
import { parsePinnedProwlerCheck } from "../controls/prowlerEvidenceTransport";
import { inlineCount } from "../i18n/auditEngagements";
import { testTitle } from "../i18n/testTitles";
import { BreakAtSeparators } from "../ui/BreakAtSeparators";
import { DateText } from "../ui/DateText";
import { formatCount } from "../ui/format";
import { Identifier } from "../ui/Identifier";
import {
  DividerRows, Facts, InlineFacts, InlineRow, ListRow, MachineText, Page, PageFailure, Region, Rows,
  TightStack, TimelineEntry,
} from "../ui/layout";
import { ActionLink } from "../ui/layout/ActionLink";
import { OutcomeBody, OutcomeDetails, OutcomePanel, OutcomeSection } from "../ui/layout/OutcomePanel";
import { personName, personStatus } from "../ui/Person";
import { PageSkeleton } from "../ui/states/PageSkeleton";
import { CheckResultBadge } from "../ui/status/CheckResultBadge";
import { DispositionText } from "../ui/status/DispositionText";
import { WrittenText } from "../ui/WrittenText";
import { checkCrumbs } from "./CheckDetail";
import { REDACTED_VALUE } from "./checkFinding";
import { CheckBasisHistory } from "./CheckDecisions";
import { CheckOutcome } from "./CheckOutcome";
import { CheckSourceFacts, CheckSubject, sourceNoun } from "./CheckSourceFacts";
import { ObservationDetailText } from "./ObservationDetailText";
import { observationIdentifierItems } from "./observationIdentifiers";
import type { SharedCheckItem } from "./sharedChecks";

/** Reads an optional part of a stored receipt; one written in an older shape is left out. */
function optionalPart<T>(value: unknown, decode: (value: unknown) => T): T | undefined {
  if (value == null) return undefined;
  try {
    return decode(value);
  } catch {
    return undefined;
  }
}

/**
 * The check as the shared revision recorded it. A redacted copy hides named fields only, so what repeats a hidden
 * value elsewhere in the receipt (the source's target, the finding's records, a script's reason for a gap) is never shown from it. The state of the
 * connection is the operator's and stays out too.
 */
function sharedCheckOf({ evidence, redacted }: AuditCheckEvidence): Check | undefined {
  const check = parsePinnedCheckEvidence(evidence);
  if (!check) return undefined;
  if (redacted) {
    return {
      ...check,
      ...(check.description === REDACTED_VALUE && { description: "" }),
      ...(check.selfReported && { selfReported: { ...check.selfReported, coverageReason: null } }),
    };
  }
  const { source: storedSource, finding: storedFinding } = evidence as Record<string, unknown>;
  const source = optionalPart(storedSource, decodeCheckSource);
  const finding = optionalPart(storedFinding, decodeFinding);
  return { ...check, ...(source && { source: { ...source, health: null } }), ...(finding && { finding }) };
}

function SharedCheckNavigation({ position, total, onPrevious, onNext }: {
  position: number;
  total: number;
  onPrevious?: () => void;
  onNext?: () => void;
}) {
  const { t } = useTranslation("audit-engagements");
  return (
    <InlineRow aria-label={t("pinnedEvidenceNavigation")} vAlign="center">
      <Text hasTabularNumbers>
        {t("itemValueOfValueNext", { value: inlineCount(position), valueNext: inlineCount(total) })}
      </Text>
      <IconButton label={t("previousItem")} tooltip={t("previousItem")} variant="ghost"
        icon={<Icon icon="arrowUp" size="sm" color="inherit" />} isDisabled={!onPrevious} onClick={onPrevious} />
      <IconButton label={t("nextItem")} tooltip={t("nextItem")} variant="ghost"
        icon={<Icon icon="arrowDown" size="sm" color="inherit" />} isDisabled={!onNext} onClick={onNext} />
    </InlineRow>
  );
}

/** One check shared with an auditor, at the revision its engagement holds, in the layout of a check's own page. */
export function SharedCheckRecord({
  item,
  evidence,
  isPending,
  loadError,
  onRetry,
  onOpenFeedback,
  checksHref,
  onLeave,
  headingRef,
  notice,
  overlays,
  navigation,
}: {
  item: SharedCheckItem;
  evidence?: AuditCheckEvidence;
  isPending: boolean;
  /** Why the revision could not be read, in words. */
  loadError?: string;
  onRetry: () => void;
  onOpenFeedback: (mode: Exclude<FeedbackDrawerKind, null>) => void;
  checksHref: string;
  onLeave: () => void;
  headingRef: Ref<HTMLHeadingElement>;
  notice?: ReactNode;
  overlays?: ReactNode;
  /** Where this check stands among the shared ones, when there is more than one. */
  navigation?: { position: number; total: number; onPrevious?: () => void; onNext?: () => void };
}) {
  const { t } = useTranslation("evidence-connectors");
  const { t: auditT } = useTranslation("audit-engagements");
  const { t: controlsT } = useTranslation("controls-frameworks");
  const { t: securityT } = useTranslation("security-operations");
  const { selection, engagement, disposition } = item;
  const isTombstoned = Boolean(selection.tombstonedAt && !selection.redacted);
  const isReadable = isReviewerInspectableSelection(selection) && !isTombstoned;

  if (isReadable && isPending) {
    return (
      <PageSkeleton kind="record" hasOutcome label={t("evidence.loadingCheck")}
        breadcrumbs={checkCrumbs(checksHref, pinnedSelectionLabel(selection), onLeave)} />
    );
  }

  const check = isReadable && evidence ? sharedCheckOf(evidence) : undefined;
  const prowler = check && selection.checkId.startsWith("prowler-") ? parsePinnedProwlerCheck(check) : undefined;
  const redaction = isReadable ? evidence?.redaction : undefined;
  const title = (check && testTitle(check.title))
    ?? (selection.withdrawnAt && selection.title === "[Withdrawn]" ? auditT("withdrawnCheck")
      : selection.redactionMissing && selection.title === "[Redacted]" ? auditT("restrictedCheck")
      : pinnedSelectionLabel(selection));
  const saysWithdrawn = title === auditT("withdrawnCheck");
  const openFollowUps = item.followUps.filter((followUp) => followUp.turnState !== "resolved");
  const subjectLabel = check?.selfReported ? controlsT("subject") : sourceNoun(check?.source).label;
  // A redacted copy names its digest among the redaction's details.
  const revision = isReadable && !redaction ? evidence?.evidenceRevisionDigest : undefined;

  const facts = (
    <Facts placement="page">
      {navigation && (
        <MetadataListItem label={t("evidence.sharedChecks")}><SharedCheckNavigation {...navigation} /></MetadataListItem>
      )}
      {prowler ? (
        <MetadataListItem label={auditT("resource")}>
          <MachineText><bdi><BreakAtSeparators value={prowler.resourceId} /></bdi></MachineText>
        </MetadataListItem>
      ) : check && (
        <>
          <MetadataListItem label={subjectLabel}><CheckSubject check={check} /></MetadataListItem>
          <CheckSourceFacts check={check} omitSubject omitGaps={check.status === "insufficient_evidence"} />
        </>
      )}
      {prowler?.accountId && (
        <MetadataListItem label={auditT("awsAccount")}><MachineText><bdi>{prowler.accountId}</bdi></MachineText></MetadataListItem>
      )}
      {prowler?.region && <MetadataListItem label={controlsT("region")}><Text>{prowler.region}</Text></MetadataListItem>}
      {prowler?.service && <MetadataListItem label={controlsT("service")}><Text>{prowler.service}</Text></MetadataListItem>}
      {check && <MetadataListItem label={t("evidence.checked")}><DateText value={check.checkedAt} withTime /></MetadataListItem>}
      <MetadataListItem label={t("evidence.auditEngagement")}>
        <TightStack>
          <Text>{engagement.title}</Text>
          <ActionLink isFlush label={t("evidence.openInEngagement")}
            href={pinnedCheckEngagementHref(engagement.id, selection.checkId, selection.evidenceRevisionDigest)} />
        </TightStack>
      </MetadataListItem>
      {(disposition || isReviewerInspectableSelection(selection)) && (
        <MetadataListItem label={auditT("disposition")}>
          {disposition ? <DispositionText disposition={disposition.disposition} /> : <Text>{t("evidence.needsReview")}</Text>}
        </MetadataListItem>
      )}
      {revision && (
        <MetadataListItem label={auditT("evidenceRevision")}>
          <Identifier value={revision} label={auditT("evidenceRevisionDigest")} />
        </MetadataListItem>
      )}
      {isReadable && evidence?.captureDigest && (
        <MetadataListItem label={auditT("captureDigest")}>
          <Identifier value={evidence.captureDigest} label={auditT("captureDigest2")} />
        </MetadataListItem>
      )}
    </Facts>
  );

  const identifiers = check ? observationIdentifierItems(check.observations) : [];
  const withdrawnBy = withdrawnByPerson(selection);

  return (
    <Page
      type="record"
      keepsHeaderEmbedded
      title={title}
      headingRef={headingRef}
      breadcrumbs={checkCrumbs(checksHref, title, onLeave)}
      notice={notice}
      overlays={overlays}
      status={(
        <>
          {check && <CheckResultBadge result={check.status} />}
          {isReadable && (evidence?.redacted || redaction) && <AuditLifecycleText kind="retention" state="redacted" />}
          {selection.withdrawnAt && !saysWithdrawn && <AuditLifecycleText kind="retention" state="withdrawn" />}
          {!selection.withdrawnAt && isTombstoned && <AuditLifecycleText kind="retention" state="tombstoned" />}
        </>
      )}
      primaryAction={isReadable && evidence && !loadError ? (
        <>
          <Button label={auditT("openFollowUp")} variant="secondary" onClick={() => onOpenFeedback("follow_up")} />
          <Button label={auditT("recordDisposition")} variant="primary" onClick={() => onOpenFeedback("disposition")} />
        </>
      ) : undefined}
      plainFacts
      leadFacts={[prowler ? auditT("resource") : subjectLabel, auditT("disposition")]}
      facts={facts}
    >
      {check && (
        <>
          <CheckOutcome check={check} opensWithSummary />
          {evidence && <CheckBasisHistory basis={evidence.basis} />}
        </>
      )}
      {selection.withdrawnAt ? (
        <OutcomePanel isSlim lead={auditT("reviewerAccessToThisRecordHasEndedEarlierExported")}>
          <OutcomeDetails>
            <TightStack>
              <InlineFacts items={[
                withdrawnBy && <bdi>{personName(withdrawnBy)}</bdi>,
                withdrawnBy && personStatus(withdrawnBy),
                <DateText value={selection.withdrawnAt} withTime />,
              ]} />
              {selection.withdrawnReason && (
                <Text as="p" color="secondary">{auditT("reasonWithdrawnReason", { withdrawnReason: selection.withdrawnReason })}</Text>
              )}
            </TightStack>
          </OutcomeDetails>
        </OutcomePanel>
      ) : selection.redactionMissing ? (
        <OutcomePanel isSlim lead={auditT("redactedCopyRequired")}>
          <OutcomeDetails>
            <Text as="p">{auditT("thisEngagementRestrictsConnectorCheckReceiptsToRedactedCopies")}</Text>
          </OutcomeDetails>
        </OutcomePanel>
      ) : isTombstoned && selection.tombstonedAt ? (
        <TightStack>
          <Text as="p"><Trans ns="audit-engagements" i18nKey="deletedReceipt"
            components={{ date: <DateText value={selection.tombstonedAt} withTime /> }} /></Text>
          <Facts placement="stack">
            <MetadataListItem label={auditT("evidenceRevision")}>
              <Identifier value={selection.evidenceRevisionDigest} label={auditT("evidenceRevisionDigest")} />
            </MetadataListItem>
          </Facts>
        </TightStack>
      ) : loadError ? (
        <PageFailure kind="load" title={loadError} onRetry={onRetry} />
      ) : null}
      <OutcomeBody>
        {openFollowUps.length > 0 && (
          <Region title={t("evidence.followUps")} level={2}>
            <Rows kind="log" aria-label={t("evidence.openFollowUpsOnThisCheck")}>
              {openFollowUps.map((followUp) => (
                <ListRow
                  key={followUp.id}
                  title={<FollowUpTurnStateText state={followUp.turnState} />}
                  href={engagementHref({ engagementId: engagement.id, section: "feedback", followUpId: followUp.id })}
                  activateHint={t("evidence.openThread")}
                  body={followUp.prompt ? <WrittenText>{followUp.prompt}</WrittenText> : undefined}
                />
              ))}
            </Rows>
          </Region>
        )}

        {redaction && (
          <OutcomeSection title={auditT("redactedCopyDetails")}><RedactionDetailsBlock redaction={redaction} /></OutcomeSection>
        )}

        {isReadable && evidence && !check && (
          <OutcomeSection title={auditT("pinnedCheckReceipt")}>
            <WrittenText as="p"><MachineText>{JSON.stringify(evidence.evidence, null, 2)}</MachineText></WrittenText>
          </OutcomeSection>
        )}

        {check && (
          <>
            <Region
              title={t("evidence.observations")}
              level={2}
              headingId="shared-check-observations-heading"
              meta={check.observations.length > 1 ? formatCount(check.observations.length) : undefined}
            >
              {check.observations.length > 0 ? (
                <DividerRows as="ol" aria-labelledby="shared-check-observations-heading">
                  {check.observations.map((observation, index) => (
                    <TimelineEntry
                      key={`${observation.id}-${index}`}
                      title={observation.label}
                      meta={[
                        <DateText key="recorded" value={observation.recordedAt} withTime />,
                        <bdi key="source">{observation.source}</bdi>,
                      ]}
                    >
                      <ObservationDetailText detail={observation.detail} />
                    </TimelineEntry>
                  ))}
                </DividerRows>
              ) : (
                <Text as="p" color="secondary">{t("evidence.noObservationsWereRecordedForThisCheck")}</Text>
              )}
            </Region>

            <OutcomeSection title={t("evidence.rule")}>
              <Text as="p">{prowler ? <BreakAtSeparators value={check.rule} /> : check.rule}</Text>
            </OutcomeSection>

            {evidence?.exception
              ? <PinnedException exception={evidence.exception} level={2} />
              : evidence?.coveredBy && <CoveredBy covering={evidence.coveredBy} linked={false} />}

            {(prowler || identifiers.length > 0) && (
              <OutcomeSection title={t("evidence.details")}>
                <Facts placement="peek" aria-label={prowler ? auditT("pinnedProwlerVerificationIdentifiers") : undefined}>
                  {prowler?.scannerVersion && (
                    <MetadataListItem label={controlsT("scanner")}>{securityT("prowler.version", { version: prowler.scannerVersion })}</MetadataListItem>
                  )}
                  {prowler?.prowlerCheckId && (
                    <MetadataListItem label={auditT("scannerCheck")}>
                      <MachineText><bdi><BreakAtSeparators value={prowler.prowlerCheckId} /></bdi></MachineText>
                    </MetadataListItem>
                  )}
                  {prowler?.sourceDigest && (
                    <MetadataListItem label={auditT("sourceFingerprint")}>
                      <Identifier value={prowler.sourceDigest} label={auditT("sourceFingerprint2")} />
                    </MetadataListItem>
                  )}
                  {prowler && (
                    <MetadataListItem label={auditT("check")}>
                      <Identifier value={selection.checkId} label={auditT("checkID")} />
                    </MetadataListItem>
                  )}
                  {identifiers}
                </Facts>
              </OutcomeSection>
            )}
          </>
        )}
      </OutcomeBody>
    </Page>
  );
}
