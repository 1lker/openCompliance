import { ApproveButton } from "../assessments/ApproveButton";
import { type Approval, fullFormDpia, openDpiaDraft, useAssessments, type Version } from "../assessments/queries";
import { AssessmentFacts } from "../assessments/AssessmentRecord";
import { LinkedAssessments } from "../assessments/Assessments";
import { Trans, useTranslation } from "react-i18next";
import { formatInlineCount } from "../i18n/privacy";
import { RetryButton } from "../privacy/PrivacyFeedback";
import { TabCount } from "../ui/layout/TabCount";
import { Banner } from "@astryxdesign/core/Banner";
import { BreadcrumbItem, Breadcrumbs } from "@astryxdesign/core/Breadcrumbs";
import { Button } from "@astryxdesign/core/Button";
import { Collapsible } from "@astryxdesign/core/Collapsible";
import { Divider } from "@astryxdesign/core/Divider";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Link } from "@astryxdesign/core/Link";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { MoreMenu, type MoreMenuProps } from "@astryxdesign/core/MoreMenu";
import { Tab, TabList } from "@astryxdesign/core/TabList";
import { Text } from "@astryxdesign/core/Text";
import { useRouter } from "@tanstack/react-router";
import { useEffect, useMemo, useRef, useState, type MouseEvent, type ReactNode } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { controlRecordHref } from "../controls/links";
import { scopeHref } from "../program-scope/route";
import { scopeKinds } from "../program-scope/transport";
import { riskRecordHref } from "../risk-register/route";
import { createRequestId } from "../shared/requestId";
import { useIsNarrow } from "../ui/breakpoints";
import { DateText } from "../ui/DateText";
import { useRecordTitle } from "../ui/documentTitle";
import { useActionToast } from "../ui/feedback";
import {
  ContentStack,
  Facts,
  InlineFacts,
  Page,
  PageFailure,
  RecordText,
  RecordTexts,
  Region,
  TabPanel,
  TightStack,
  Timeline,
  TimelineEntry,
  type TimelineEntryProps,
} from "../ui/layout";
import { OriginScope } from "../ui/layout/OriginScope";
import { usePageHostContext } from "../ui/layout/PageHostContext";
import { WayfindingBreadcrumbs } from "../ui/layout/WayfindingBreadcrumbs";
import { ConfirmDialog } from "../ui/overlay/Dialogs";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { OwnerField } from "../ui/people/OwnerField";
import { Person, personName, type PersonRecord } from "../ui/Person";
import { PageSkeleton, RegionSkeleton } from "../ui/states/PageSkeleton";
import { WrittenText } from "../ui/WrittenText";
import { vendorHref } from "../vendors/route";
import { ActivityOutcome } from "./ActivityOutcome";
import {
  ChangeReviewIntervalDialog,
  MarkReviewedDialog,
} from "./ActivityReviewDialog";
import { ActivityDpiaDrawer } from "./ActivityDpiaDrawer";
import DpiaScreeningDrawer from "./DpiaScreeningDrawer";
import ProcessingActivityFormDrawer from "./ProcessingActivityFormDrawer";
import ProcessingActivityLinkedPeek, { type LinkedRecordPeekTarget } from "./ProcessingActivityLinkedPeek";
import ProcessingActivityRevisions from "./ProcessingActivityRevisions";
import {
  ActivityLifecycleText,
  ActivityReviewText,
  DpiaDecisionText,
  DpiaScreeningOutcomeText,
  DpiaStatusText,
  MissingLegalBasisText,
} from "./ProcessingActivityStatus";
import { useActivityOwnerSave } from "./ownerSave";
import {
  useChangeActivityStatusMutation,
  useDpiaRecordsQuery,
  useDpiaScreeningsQuery,
  useProcessingActivityDetailQuery,
  useProcessingActivityRevisionsQuery,
} from "./queries";
import {
  buildRecordHref,
  parseRecordTab,
  registerBreadcrumbHref,
  type ProcessingActivityRecordTab,
} from "./route";
import {
  CATALOG_PAGE_SIZE,
  DPIA_SCREENING_QUESTION_KEYS,
  dpiaDecisionKeys,
  dpiaScreeningOutcomeKeys,
  dpiaScreeningQuestionKeys,
  effectiveDpiaStatus,
  formatReviewInterval,
  isApprovedDpiaDecision,
  legalBasisKeys,
  editableDpia,
  isDpiaOutdated,
  matchingCurrentDpia,
  processingActivityChangeLabel,
  processingActivityErrorKey,
  processingRoleKeys,
  type DpiaRecord,
  type DpiaScreening,
  type ProcessingActivity,
} from "./types";
import { Pager, RecordNotFound } from "../ui/states";

type RecordOverlay =
  | "edit"
  | "review"
  | "interval"
  | "screen"
  | "dpia"
  | "retire"
  | "reactivate"
  | null;

type LinkedPeekOpener = (event: MouseEvent, target: LinkedRecordPeekTarget) => void;

function DetailsTab({
  activity,
  useHeavyPeek,
  activeLinkedPeek,
  onOpenLinked,
}: {
  activity: ProcessingActivity;
  useHeavyPeek: boolean;
  activeLinkedPeek: LinkedRecordPeekTarget | null;
  onOpenLinked: LinkedPeekOpener;
}) {
  const { t } = useTranslation("privacy");
  const hasProseDetails = Boolean(
    activity.controllerDetails
    || activity.legalBasisNotes
    || activity.reviewNote,
  );
  const hasLinkedRecords =
    activity.processors.length > 0
    || activity.securityMeasures.length > 0
    || activity.systems.length > 0;

  return (
    <>
      <Region title={t("processing.detailsTitle")}>
        <ContentStack>
          <Facts placement="pane">
            {(activity.legalBasis || activity.role === "controller") && (
              <MetadataListItem label={t("processing.legalBasis")}>
                {activity.legalBasis
                  ? <Text>{t(legalBasisKeys[activity.legalBasis])}</Text>
                  : <MissingLegalBasisText />}
              </MetadataListItem>
            )}
            <MetadataListItem label={t("processing.sensitive")}>
              <Text>{activity.specialCategories ? t("processing.yes") : t("processing.no")}</Text>
            </MetadataListItem>
            <MetadataListItem label={t("processing.largeScale")}>
              <Text>{activity.largeScale ? t("processing.yes") : t("processing.no")}</Text>
            </MetadataListItem>
            <MetadataListItem label={t("processing.retentionPeriod")}>
              {activity.retentionPeriod?.trim()
                ? <WrittenText>{activity.retentionPeriod}</WrittenText>
                : <Text color="secondary">{t("dsr.notRecorded")}</Text>}
            </MetadataListItem>
            <MetadataListItem label={t("processing.reviewCadence")}>
              <InlineFacts
                tone="body"
                items={[
                  formatReviewInterval(activity.reviewIntervalDays),
                  activity.lastReviewedOn ? (
                    <Trans ns="privacy" i18nKey="processing.reviewedAt" components={{ date: <DateText value={activity.lastReviewedOn} /> }} />
                  ) : null,
                ]}
              />
            </MetadataListItem>
            {activity.categoriesOfDataSubjects.length > 0 && (
              <MetadataListItem label={t("processing.dataSubjects")}>
                <Text>{activity.categoriesOfDataSubjects.join(", ")}</Text>
              </MetadataListItem>
            )}
            {activity.categoriesOfPersonalData.length > 0 && (
              <MetadataListItem label={t("processing.personalData")}>
                <Text>{activity.categoriesOfPersonalData.join(", ")}</Text>
              </MetadataListItem>
            )}
            {activity.recipients.length > 0 && (
              <MetadataListItem label={t("processing.recipients")}>
                <Text>{activity.recipients.join(", ")}</Text>
              </MetadataListItem>
            )}
            {activity.thirdCountryTransfers && (
              <MetadataListItem label={t("processing.outsideEea")}>
                <WrittenText>{activity.thirdCountryTransfers}</WrittenText>
              </MetadataListItem>
            )}
            {activity.transferSafeguard && (
              <MetadataListItem label={t("processing.safeguard")}>
                <WrittenText>{activity.transferSafeguard}</WrittenText>
              </MetadataListItem>
            )}
          </Facts>

          {hasProseDetails && (
            <RecordTexts>
              {activity.controllerDetails && (
                <RecordText label={t("processing.controllerDetails")}>
                  <WrittenText>{activity.controllerDetails}</WrittenText>
                </RecordText>
              )}
              {activity.legalBasisNotes && (
                <RecordText label={t("processing.legalBasisNotes")}>
                  <WrittenText>{activity.legalBasisNotes}</WrittenText>
                </RecordText>
              )}
              {activity.reviewNote && (
                <RecordText label={t("processing.latestReviewNote")}>
                  <WrittenText>{activity.reviewNote}</WrittenText>
                </RecordText>
              )}
            </RecordTexts>
          )}
        </ContentStack>
      </Region>

      {hasLinkedRecords && (
        <Region title={t("processing.linkedRecords")}>
          <Facts placement="pane">
            {activity.processors.length > 0 && (
              <MetadataListItem label={t("processing.processors")}>
                <TightStack>
                  {activity.processors.map((vendor) => (
                    <InlineFacts
                      key={vendor.id}
                      tone="body"
                      items={[
                        <OriginScope key="name" origin={activity.name}>
                          <Link
                            href={vendorHref(vendor.id)}
                            aria-current={
                              useHeavyPeek && activeLinkedPeek?.kind === "vendor" && activeLinkedPeek.id === vendor.id
                                ? "true"
                                : undefined
                            }
                            onClick={useHeavyPeek
                              ? (event) => onOpenLinked(event, { kind: "vendor", id: vendor.id, title: vendor.name })
                              : undefined}
                          >
                            {vendor.name}
                          </Link>
                        </OriginScope>,
                        vendor.country,
                      ]}
                    />
                  ))}
                </TightStack>
              </MetadataListItem>
            )}
            {activity.securityMeasures.length > 0 && (
              <MetadataListItem label={t("processing.securityMeasures")}>
                <TightStack>
                  {activity.securityMeasures.map((control) => (
                    <OriginScope key={control.id} origin={activity.name}>
                      <Link
                        href={controlRecordHref(control.id)}
                        aria-current={
                          useHeavyPeek && activeLinkedPeek?.kind === "control" && activeLinkedPeek.id === control.id
                            ? "true"
                            : undefined
                        }
                        onClick={useHeavyPeek
                          ? (event) => onOpenLinked(event, { kind: "control", id: control.id, title: control.title })
                          : undefined}
                      >
                        {control.title}
                      </Link>
                    </OriginScope>
                  ))}
                </TightStack>
              </MetadataListItem>
            )}
            {activity.systems.length > 0 && (
              <MetadataListItem label={t("processing.systems")}>
                <TightStack>
                  {activity.systems.map((system) => {
                    const kindLabel = Object.hasOwn(scopeKinds, system.kind)
                      ? t(`processing.scope.${system.kind}`)
                      : system.kind;
                    return (
                      <InlineFacts
                        key={system.id}
                        tone="body"
                        items={[
                          <OriginScope key="name" origin={activity.name}>
                            <Link
                              href={scopeHref({ filter: "active", entryId: system.id })}
                              aria-current={
                                activeLinkedPeek?.kind === "scope" && activeLinkedPeek.id === system.id
                                  ? "true"
                                  : undefined
                              }
                              onClick={(event) => onOpenLinked(event, { kind: "scope", id: system.id, title: system.name })}
                            >
                              {system.name}
                            </Link>
                          </OriginScope>,
                          kindLabel,
                        ]}
                      />
                    );
                  })}
                </TightStack>
              </MetadataListItem>
            )}
          </Facts>
        </Region>
      )}
    </>
  );
}

/** What a screening answered and came to; `outcome` is drawn by the caller, which knows whether it is in effect. */
function ScreeningDetails({ screening, outcome }: { screening: DpiaScreening; outcome: ReactNode }) {
  const { t } = useTranslation("privacy");
  const triggered = DPIA_SCREENING_QUESTION_KEYS.filter((key) => screening.answers[key]);
  return (
    <>
      <Facts placement="page">
        <MetadataListItem label={t("processing.outcome")}>{outcome}</MetadataListItem>
        <MetadataListItem label={t(screening.awaitingApproval ? "approval.submittedBy" : "processing.screened")}>
          <Person
            person={screening.screenedBy}
            inline
            secondary={<DateText value={screening.screenedAt} withTime />}
          />
        </MetadataListItem>
        {screening.submittedBy && (
          <MetadataListItem label={t("approval.submittedBy")}>
            <Person
              person={screening.submittedBy}
              inline
              secondary={screening.submittedAt ? <DateText value={screening.submittedAt} withTime /> : undefined}
            />
          </MetadataListItem>
        )}
        {screening.approver && (
          <MetadataListItem label={t("processing.approver")}>
            <Person
              person={screening.approver}
              inline
              secondary={screening.singleOperator ? t("processing.noIndependentApprover") : undefined}
            />
          </MetadataListItem>
        )}
      </Facts>

      <RecordTexts>
        <RecordText label={t("processing.triggeredCriteria")}>
          {triggered.length > 0 ? (
            <TightStack>
              {triggered.map((key) => (
                <Text key={key}>{t(dpiaScreeningQuestionKeys[key])}</Text>
              ))}
            </TightStack>
          ) : (
            <Text color="secondary">{t("processing.noCriteria")}</Text>
          )}
        </RecordText>
        {screening.reason && (
          <RecordText label={t("processing.reason")}>
            <WrittenText>{screening.reason}</WrittenText>
          </RecordText>
        )}
      </RecordTexts>

      <Collapsible defaultIsOpen={false} trigger={<Text as="span">{t("processing.showAnswers")}</Text>}>
        <ContentStack>
          <Divider />
          <Facts placement="pane" aria-label={t("processing.answers")}>
            {DPIA_SCREENING_QUESTION_KEYS.map((key) => (
              <MetadataListItem key={key} label={t(dpiaScreeningQuestionKeys[key])}>
                <Text color={screening.answers[key] ? "primary" : "secondary"}>
                  {screening.answers[key] ? t("processing.yes") : t("processing.no")}
                </Text>
              </MetadataListItem>
            ))}
          </Facts>
        </ContentStack>
      </Collapsible>
    </>
  );
}

function DpiaRecordMetadata({
  record,
  originLabel,
  useHeavyPeek,
  activeLinkedPeek,
  onOpenLinked,
}: {
  record: DpiaRecord;
  originLabel: string;
  useHeavyPeek: boolean;
  activeLinkedPeek: LinkedRecordPeekTarget | null;
  onOpenLinked: LinkedPeekOpener;
}) {
  const { t } = useTranslation("privacy");
  return (
    <ContentStack>
      <Facts placement="page">
        <MetadataListItem label={t(record.awaitingApproval ? "assessment.opening.proposedDecision" : "processing.decision")}>
          {record.awaitingApproval ? t(dpiaDecisionKeys[record.decision]) : <DpiaDecisionText decision={record.decision} />}
        </MetadataListItem>
        <MetadataListItem label={t("processing.approver")}>
          <Person
            person={record.approver}
            inline
            secondary={[
              record.singleOperator ? t("processing.noIndependentApprover") : null,
              record.decidedAt
                ? <Trans ns="privacy" i18nKey="processing.decided" components={{ date: <DateText value={record.decidedAt} withTime /> }} />
                : null,
            ]}
          />
        </MetadataListItem>
        {/* On an approval by the named person the approver recorded it, so the row names who submitted it. */}
        <MetadataListItem label={t(record.awaitingApproval || record.submittedBy ? "approval.submittedBy" : "processing.recordedBy")}>
          <Person
            person={record.submittedBy ?? record.recordedBy}
            inline
            secondary={<DateText value={record.submittedAt ?? record.recordedAt} withTime />}
          />
        </MetadataListItem>
      </Facts>
      <RecordTexts>
        <RecordText label={t("processing.description")}>
          <WrittenText>{record.description}</WrittenText>
        </RecordText>
        <RecordText label={t("processing.necessity")}>
          <WrittenText>{record.necessityAndProportionality}</WrittenText>
        </RecordText>
        {record.risks.length > 0 && (
          <RecordText label={t("processing.linkedRisks")}>
            <TightStack>
              {record.risks.map((risk) => (
                <OriginScope key={risk.id} origin={originLabel}>
                  <Link
                    href={riskRecordHref(risk.id)}
                    aria-current={
                      useHeavyPeek && activeLinkedPeek?.kind === "risk" && activeLinkedPeek.id === risk.id
                        ? "true"
                        : undefined
                    }
                    onClick={useHeavyPeek
                      ? (event) => onOpenLinked(event, { kind: "risk", id: risk.id, title: risk.title })
                      : undefined}
                  >
                    {risk.title}
                  </Link>
                </OriginScope>
              ))}
            </TightStack>
          </RecordText>
        )}
        <RecordText label={t("processing.measures")}>
          <WrittenText>{record.measures}</WrittenText>
        </RecordText>
        <RecordText label={t("processing.residualRisk")}>
          <WrittenText>{record.residualRisk ?? t("processing.missing")}</WrittenText>
        </RecordText>
        {record.dpoAdvice && (
          <RecordText label={t("processing.dpoAdvice")}>
            <WrittenText>{record.dpoAdvice}</WrittenText>
          </RecordText>
        )}
      </RecordTexts>
    </ContentStack>
  );
}

function DpiaTab({
  access,
  activity,
  latestScreening,
  latestDpia,
  waitingScreening,
  waitingDpia,
  dpiaDraft,
  updatesDpia,
  useHeavyPeek,
  activeLinkedPeek,
  onOpenScreening,
  onOpenDpia,
  onOpenLinked,
}: {
  access: WorkspaceAccess;
  activity: ProcessingActivity;
  latestScreening: DpiaScreening | null;
  latestDpia: DpiaRecord | null;
  waitingScreening: DpiaScreening | null;
  waitingDpia: DpiaRecord | null;
  dpiaDraft: Version | undefined;
  /** The DPIA form opens on an earlier version, also on one from before the latest screening. */
  updatesDpia: boolean;
  useHeavyPeek: boolean;
  activeLinkedPeek: LinkedRecordPeekTarget | null;
  onOpenScreening: () => void;
  onOpenDpia: () => void;
  onOpenLinked: LinkedPeekOpener;
}) {
  const { t } = useTranslation("privacy");
  const screeningsQuery = useDpiaScreeningsQuery(access, activity.id);
  const dpiaQuery = useDpiaRecordsQuery(access, activity.id);

  const currentScreening = latestScreening ?? screeningsQuery.screenings.find((screening) => !screening.awaitingApproval) ?? null;
  const currentDpia = matchingCurrentDpia(currentScreening, latestDpia, dpiaQuery.records);
  const supersededDpias = useMemo(() => {
    const items = dpiaQuery.records.filter(
      (record) => !currentScreening || record.screeningId !== currentScreening.id,
    );
    if (
      latestDpia
      && (!currentScreening || latestDpia.screeningId !== currentScreening.id)
      && !items.some((record) => record.id === latestDpia.id)
    ) {
      return [latestDpia, ...items];
    }
    return items;
  }, [currentScreening, dpiaQuery.records, latestDpia]);

  const canRecordDpia =
    activity.status === "active"
    && (activity.dpiaStatus === "required" || activity.dpiaStatus === "completed" || currentScreening?.outcome === "required");
  // While a version waits or is a draft, its own region stands in for "DPIA required" and holds the update.
  const isDpiaOpen = Boolean(waitingDpia || dpiaDraft);
  const isWaitingOutdated = waitingDpia !== null && isDpiaOutdated(waitingDpia, currentScreening);
  const showDpiaRegion = currentDpia !== null || supersededDpias.length > 0 || (!isDpiaOpen && (
    activity.dpiaStatus === "required"
    || activity.dpiaStatus === "completed"
    || currentScreening?.outcome === "required"));

  const needsDpia = !currentDpia && !isDpiaOpen && (activity.dpiaStatus === "required" || currentScreening?.outcome === "required");

  const updateDpiaButton = (label: string) =>
    canRecordDpia ? <Button label={label} variant="secondary" onClick={onOpenDpia} /> : undefined;
  const approveButton = (approval: Approval, approver: PersonRecord | null | undefined, decision: string) =>
    approver?.id === access.memberId && activity.status === "active"
      ? <ApproveButton access={access} approval={approval} decision={decision} />
      : undefined;

  return (
    <>
      {waitingScreening && (
        <Region
          title={t("approval.screeningWaits", { name: personName(waitingScreening.approver!) })}
          actions={approveButton(
            { kind: "screening", id: waitingScreening.id }, waitingScreening.approver, t(dpiaScreeningOutcomeKeys[waitingScreening.outcome]),
          )}
        >
          <ContentStack>
            <ScreeningDetails screening={waitingScreening} outcome={t(dpiaScreeningOutcomeKeys[waitingScreening.outcome])} />
          </ContentStack>
        </Region>
      )}
      {waitingDpia && (
        <Region
          title={t(isWaitingOutdated ? "approval.dpiaSent" : "approval.dpiaWaits", { name: personName(waitingDpia.approver) })}
          meta={t("processing.versionNumber", { number: formatInlineCount(waitingDpia.version) })}
          actions={(
            <>
              {updateDpiaButton(t("processing.updateDpia"))}
              {!isWaitingOutdated && approveButton({ kind: "dpia", id: waitingDpia.id }, waitingDpia.approver, t(dpiaDecisionKeys[waitingDpia.decision]))}
            </>
          )}
        >
          <ContentStack>
            {isWaitingOutdated && (
              <Banner
                status="warning"
                collapsible={false}
                title={t(currentScreening?.outcome === "required" ? "approval.screeningChanged" : "approval.notRequired")}
              />
            )}
            <DpiaRecordMetadata
              record={waitingDpia}
              originLabel={activity.name}
              useHeavyPeek={useHeavyPeek}
              activeLinkedPeek={activeLinkedPeek}
              onOpenLinked={onOpenLinked}
            />
          </ContentStack>
        </Region>
      )}
      {dpiaDraft && (
        <Region
          title={t("processing.dpiaDraft")}
          meta={t("processing.versionNumber", { number: formatInlineCount(dpiaDraft.version) })}
          actions={activity.status === "active"
            ? <Button label={t("processing.continueDraft")} variant="secondary" onClick={onOpenDpia} />
            : undefined}
        >
          <AssessmentFacts row={dpiaDraft} />
        </Region>
      )}
      <Region
        title={t("processing.screening")}
        meta={currentScreening ? t("processing.revisionNumber", { number: formatInlineCount(currentScreening.activityRevision) }) : undefined}
        actions={activity.status === "active" ? (
          <Button
            label={currentScreening ? t("processing.updateScreening") : t("processing.screen")}
            variant="secondary"
            onClick={onOpenScreening}
          />
        ) : undefined}
      >
        <ContentStack>
          {activity.dpiaScreeningStale && (
            <Banner
              status="warning"
              collapsible={false}
              title={t("processing.reEvaluate")}
              description={t("processing.reEvaluateHint")}
            />
          )}

          {currentScreening ? (
            <ScreeningDetails
              screening={currentScreening}
              outcome={(
                <DpiaScreeningOutcomeText
                  outcome={currentScreening.outcome}
                  approved={isApprovedDpiaDecision(currentDpia?.decision)}
                  stale={activity.dpiaScreeningStale}
                />
              )}
            />
          ) : (
            <Text color="secondary">{t("processing.notYetScreened")}</Text>
          )}
        </ContentStack>
      </Region>

      {showDpiaRegion && (
        <Region
          title={t("processing.assessment")}
          meta={currentDpia ? t("processing.versionNumber", { number: formatInlineCount(currentDpia.version) }) : undefined}
          actions={isDpiaOpen ? undefined : updateDpiaButton(currentDpia || updatesDpia ? t("processing.updateDpia") : t("processing.recordDpia"))}
        >
          <ContentStack>
            {currentDpia ? (
              <DpiaRecordMetadata
                record={currentDpia}
                originLabel={activity.name}
                useHeavyPeek={useHeavyPeek}
                activeLinkedPeek={activeLinkedPeek}
                onOpenLinked={onOpenLinked}
              />
            ) : needsDpia && supersededDpias.length > 0 ? (
              <Banner status="warning" collapsible={false} title={t("processing.dpiaBeforeScreening")} />
            ) : needsDpia ? (
              <EmptyState
                isCompact
                headingLevel={3}
                title={t("processing.noDpiaYet")}
              />
            ) : null}

            {supersededDpias.length > 0 && (
              <ContentStack>
                {currentDpia && <Divider />}
                {!needsDpia && (
                  <Text color="secondary">
                    {t("processing.superseded", {
                      count: supersededDpias.length,
                      number: formatInlineCount(supersededDpias.length),
                    })}
                  </Text>
                )}
                {supersededDpias.map((record) => (
                  <Collapsible
                    key={record.id}
                    defaultIsOpen={false}
                    trigger={(
                      <Text as="span">
                        {t("processing.showSuperseded", { number: formatInlineCount(record.version) })}
                      </Text>
                    )}
                  >
                    <ContentStack>
                      <Divider />
                      <DpiaRecordMetadata
                        record={record}
                        originLabel={activity.name}
                        useHeavyPeek={useHeavyPeek}
                        activeLinkedPeek={activeLinkedPeek}
                        onOpenLinked={onOpenLinked}
                      />
                    </ContentStack>
                  </Collapsible>
                ))}
              </ContentStack>
            )}
          </ContentStack>
        </Region>
      )}
    </>
  );
}

type ActivityStreamKind = "revisions" | "screenings" | "dpias";

interface ActivityTimelineEvent {
  id: string;
  stream: ActivityStreamKind;
  at: string;
  atMs: number;
  sign: Pick<TimelineEntryProps, "icon" | "tone">;
  title: string;
  actor: PersonRecord;
  singleOperator?: boolean;
  detail?: string;
}

function streamWatermark(
  events: readonly ActivityTimelineEvent[],
  hasMore: boolean,
  isError: boolean,
): number {
  if (!hasMore || isError) return Number.NEGATIVE_INFINITY;
  let oldest = Number.POSITIVE_INFINITY;
  for (const event of events) {
    if (event.atMs < oldest) oldest = event.atMs;
  }
  return oldest;
}

function ActivityTab({
  access,
  activityId,
}: {
  access: WorkspaceAccess;
  activityId: string;
}) {
  const { t } = useTranslation("privacy");
  const [page, setPage] = useState(1);
  useEffect(() => {
    setPage(1);
  }, [activityId]);

  const revisionsQuery = useProcessingActivityRevisionsQuery(access, activityId);
  const screeningsQuery = useDpiaScreeningsQuery(access, activityId);
  const dpiaQuery = useDpiaRecordsQuery(access, activityId);

  const queriesRef = useRef({ revisionsQuery, screeningsQuery, dpiaQuery });
  queriesRef.current = { revisionsQuery, screeningsQuery, dpiaQuery };

  const initialLoading =
    revisionsQuery.isLoading || screeningsQuery.isLoading || dpiaQuery.isLoading;
  const failed = revisionsQuery.isError || screeningsQuery.isError || dpiaQuery.isError;

  const revisionEvents = useMemo<ActivityTimelineEvent[]>(
    () =>
      revisionsQuery.revisions.map((rev) => ({
        id: `rev-${rev.revision}`,
        stream: "revisions",
        at: rev.revisedAt,
        atMs: Date.parse(rev.revisedAt),
        sign: { icon: rev.revision === 1 ? "oc:add" : rev.change === "reviewed" ? "oc:inReview" : "oc:draft" },
        title: t("processing.revisionEvent", {
          number: formatInlineCount(rev.revision),
          change: processingActivityChangeLabel(rev.change),
        }),
        actor: rev.revisedBy,
        detail: rev.change === "reviewed" ? (rev.reviewNote ?? undefined) : undefined,
      })),
    [revisionsQuery.revisions, t],
  );
  const screeningEvents = useMemo<ActivityTimelineEvent[]>(
    () =>
      screeningsQuery.screenings.map((screening) => ({
        id: `screening-${screening.id}`,
        stream: "screenings",
        at: screening.screenedAt,
        atMs: Date.parse(screening.screenedAt),
        sign: { icon: screening.awaitingApproval ? "oc:sent" : "oc:applicability" },
        title: t(screening.awaitingApproval ? "approval.screeningSentEvent" : "processing.screeningEvent", { outcome: t(dpiaScreeningOutcomeKeys[screening.outcome]) }),
        actor: screening.screenedBy,
        singleOperator: screening.singleOperator,
        detail: screening.reason ?? undefined,
      })),
    [screeningsQuery.screenings, t],
  );
  const dpiaEvents = useMemo<ActivityTimelineEvent[]>(
    () =>
      dpiaQuery.records.map((record) => ({
        id: `dpia-${record.id}`,
        stream: "dpias",
        at: record.recordedAt,
        atMs: Date.parse(record.recordedAt),
        sign: { icon: "oc:risks" },
        title: t("processing.dpiaEvent", {
          number: formatInlineCount(record.version),
          decision: t(dpiaDecisionKeys[record.decision]),
        }),
        actor: record.recordedBy,
        singleOperator: record.singleOperator,
      })),
    [dpiaQuery.records, t],
  );

  const watermarks = useMemo(
    () => ({
      revisions: streamWatermark(revisionEvents, revisionsQuery.hasMore, revisionsQuery.isError),
      screenings: streamWatermark(screeningEvents, screeningsQuery.hasMore, screeningsQuery.isError),
      dpias: streamWatermark(dpiaEvents, dpiaQuery.hasMore, dpiaQuery.isError),
    }),
    [
      dpiaEvents,
      dpiaQuery.hasMore,
      dpiaQuery.isError,
      revisionEvents,
      revisionsQuery.hasMore,
      revisionsQuery.isError,
      screeningEvents,
      screeningsQuery.hasMore,
      screeningsQuery.isError,
    ],
  );

  const events = useMemo<ActivityTimelineEvent[]>(
    () =>
      [...revisionEvents, ...screeningEvents, ...dpiaEvents].sort(
        (left, right) => right.atMs - left.atMs || left.id.localeCompare(right.id),
      ),
    [dpiaEvents, revisionEvents, screeningEvents],
  );

  const confirmedCount = useMemo(() => {
    let count = 0;
    for (const event of events) {
      const otherWatermark = Math.max(
        event.stream === "revisions" ? Number.NEGATIVE_INFINITY : watermarks.revisions,
        event.stream === "screenings" ? Number.NEGATIVE_INFINITY : watermarks.screenings,
        event.stream === "dpias" ? Number.NEGATIVE_INFINITY : watermarks.dpias,
      );
      if (event.atMs > otherWatermark) count += 1;
    }
    return count;
  }, [events, watermarks]);

  const needed = page * CATALOG_PAGE_SIZE;
  const nextStreamToLoad = useMemo<ActivityStreamKind | null>(() => {
    if (initialLoading || confirmedCount >= needed) return null;
    const candidates: Array<{
      stream: ActivityStreamKind;
      watermark: number;
      fetching: boolean;
    }> = [];
    if (revisionsQuery.hasMore && !revisionsQuery.isError) {
      candidates.push({
        stream: "revisions",
        watermark: watermarks.revisions,
        fetching: revisionsQuery.isFetchingNextPage,
      });
    }
    if (screeningsQuery.hasMore && !screeningsQuery.isError) {
      candidates.push({
        stream: "screenings",
        watermark: watermarks.screenings,
        fetching: screeningsQuery.isFetchingNextPage,
      });
    }
    if (dpiaQuery.hasMore && !dpiaQuery.isError) {
      candidates.push({
        stream: "dpias",
        watermark: watermarks.dpias,
        fetching: dpiaQuery.isFetchingNextPage,
      });
    }
    if (candidates.length === 0) return null;
    candidates.sort((left, right) => right.watermark - left.watermark);
    const top = candidates[0]!;
    return top.fetching ? null : top.stream;
  }, [
    confirmedCount,
    dpiaQuery.hasMore,
    dpiaQuery.isError,
    dpiaQuery.isFetchingNextPage,
    initialLoading,
    needed,
    revisionsQuery.hasMore,
    revisionsQuery.isError,
    revisionsQuery.isFetchingNextPage,
    screeningsQuery.hasMore,
    screeningsQuery.isError,
    screeningsQuery.isFetchingNextPage,
    watermarks,
  ]);

  useEffect(() => {
    if (nextStreamToLoad === "revisions") queriesRef.current.revisionsQuery.loadMore();
    else if (nextStreamToLoad === "screenings") queriesRef.current.screeningsQuery.loadMore();
    else if (nextStreamToLoad === "dpias") queriesRef.current.dpiaQuery.loadMore();
  }, [nextStreamToLoad]);

  const loadingMore =
    revisionsQuery.isFetchingNextPage
    || screeningsQuery.isFetchingNextPage
    || dpiaQuery.isFetchingNextPage
    || nextStreamToLoad !== null;

  const pageStart = (page - 1) * CATALOG_PAGE_SIZE;
  const pageEvents = events.slice(pageStart, pageStart + CATALOG_PAGE_SIZE);
  const anyStreamHasMore =
    revisionsQuery.hasMore || screeningsQuery.hasMore || dpiaQuery.hasMore;
  const hasMore = events.length > pageStart + CATALOG_PAGE_SIZE || anyStreamHasMore;
  const showPagination = page > 1 || hasMore;

  if (initialLoading && events.length === 0) {
    return <RegionSkeleton label={t("processing.loadingEvents")} rows={3} />;
  }

  return (
    <Region title={t("processing.eventLog")} isTitleHidden>
      <ContentStack>
        {failed && (
          <PageFailure
            kind="load"
            title={t("processing.eventsFailed")}
            action={<RetryButton onClick={() => {
              if (revisionsQuery.isError) revisionsQuery.refetch();
              if (screeningsQuery.isError) screeningsQuery.refetch();
              if (dpiaQuery.isError) dpiaQuery.refetch();
            }} />}
          />
        )}
        {pageEvents.length === 0 && loadingMore ? (
          <RegionSkeleton label={t("processing.loadingOlderEvents")} rows={3} />
        ) : pageEvents.length === 0 ? (
          <EmptyState
            isCompact
            headingLevel={3}
            title={page === 1 ? t("processing.noEvents") : t("processing.noOlderEvents")}
          />
        ) : (
          <Timeline aria-label={t("processing.events")}>
            {pageEvents.map((event) => (
              <TimelineEntry
                key={event.id}
                {...event.sign}
                title={event.title}
                at={<DateText value={event.at} withTime />}
                by={[
                  <Person key="by" person={event.actor} inline />,
                  event.singleOperator && t("processing.noIndependentApprover"),
                ]}
              >
                {event.detail && <WrittenText as="p">{event.detail}</WrittenText>}
              </TimelineEntry>
            ))}
          </Timeline>
        )}

        {showPagination && (
          <Pager
            label={t("processing.eventPages")}
            page={page}
            pageSize={CATALOG_PAGE_SIZE}
            itemCount={pageEvents.length}
            hasMore={hasMore}
            isDisabled={loadingMore}
            onChange={setPage}
          />
        )}
      </ContentStack>
    </Region>
  );
}

/**
 * Pattern 1 heavy record page for `/processing-activities/$activityId`.
 * Top-to-bottom reading order (DESIGN-GATE Check 1):
 * Breadcrumbs -> PageHeader -> Divider -> unframed multi-column MetadataList facts strip -> TabList -> sections.
 */
export default function ProcessingActivityRecordPage({
  access,
  activityId,
  search,
  onAccessChange,
}: {
  access: WorkspaceAccess;
  activityId: string;
  search: string;
  onAccessChange: (error?: ApiError) => void;
}) {
  const { t } = useTranslation("privacy");
  const router = useRouter();
  const host = usePageHostContext();
  const toast = useActionToast();
  const isNarrow = useIsNarrow();
  const useHeavyPeek = !isNarrow;
  const headingRef = useRef<HTMLHeadingElement>(null);

  const activeTab = parseRecordTab(search);
  const fromParam = new URLSearchParams(search).get("from") ?? undefined;
  const backHref = registerBreadcrumbHref(search);

  const ownerSave = useActivityOwnerSave(access);
  const [overlay, setOverlay] = useState<RecordOverlay>(null);
  const [linkedPeek, setLinkedPeek] = useState<LinkedRecordPeekTarget | null>(null);
  const [statusError, setStatusError] = useState("");

  function openOverlay(next: RecordOverlay) {
    if (next !== null) setLinkedPeek(null);
    setOverlay(next);
  }

  function handleOpenLinked(event: MouseEvent, target: LinkedRecordPeekTarget) {
    if (event.metaKey || event.ctrlKey || event.shiftKey || event.altKey || event.button !== 0) return;
    if (!useHeavyPeek && target.kind !== "scope") return;
    event.preventDefault();
    setOverlay(null);
    setLinkedPeek(target);
  }

  const { detail, notFound, isLoading, isError, refetch } = useProcessingActivityDetailQuery(
    access,
    activityId,
  );
  const statusMutation = useChangeActivityStatusMutation(access);

  const activity = detail?.activity;
  const screenings = useDpiaScreeningsQuery(access, activity?.id ?? null);
  const dpias = useDpiaRecordsQuery(access, activity?.id ?? null);
  const linked = useAssessments(access, "dpia", { activity: activity?.id ?? "", page: "1" }, Boolean(activity));
  // Signed versions also appear in the original history. Count each version only once.
  const versions = new Set([
    ...dpias.records.map((record) => record.id),
    ...(linked.data?.records ?? []).map((record) => record.id),
  ]);
  const historyPending = screenings.isError || dpias.isError || screenings.isLoading || dpias.isLoading;
  const assessments = linked.isError || linked.isLoading || historyPending
    ? undefined
    : screenings.screenings.length + versions.size;
  const hasMore = screenings.hasMore || dpias.hasMore || Boolean(linked.data?.hasMore);
  useRecordTitle(activity?.name);

  useEffect(() => {
    setLinkedPeek(null);
  }, [activeTab, activityId]);

  useEffect(() => {
    if (activity?.id) headingRef.current?.focus();
  }, [activity?.id]);

  function setTab(nextTab: ProcessingActivityRecordTab) {
    const href = buildRecordHref(activityId, { tab: nextTab, from: fromParam });
    void router.navigate({ href, replace: true });
  }

  async function confirmStatusChange(target: ProcessingActivity, nextStatus: "active" | "retired") {
    setStatusError("");
    try {
      await statusMutation.mutateAsync({
        activityId: target.id,
        input: { expectedRevision: target.revision, status: nextStatus },
        requestId: createRequestId(),
      });
      setOverlay(null);
      toast.done(nextStatus === "retired" ? t("processing.retiredSuccess") : t("processing.reactivatedSuccess"));
    } catch (failure) {
      setStatusError(
        processingActivityErrorKey(
          failure,
          nextStatus === "retired"
            ? "processing.retireFailed"
            : "processing.reactivateFailed",
        ),
      );
    }
  }

  const breadcrumbs = (current?: string) => (
    <Breadcrumbs label={t("processing.navigation")}>
      <BreadcrumbItem href={backHref}>{t("processing.activities")}</BreadcrumbItem>
      {current && <BreadcrumbItem isCurrent>{current}</BreadcrumbItem>}
    </Breadcrumbs>
  );

  if (notFound) {
    return (
      <Page type="record" title={t("processing.processingActivity")} breadcrumbs={breadcrumbs(t("processing.missingRecord"))}>
        <RecordNotFound
          title={t("processing.notFound")}
          description={t("actions.recordNotFoundHint")}
          back={{ href: backHref, label: t("processing.backToActivities") }}
        />
      </Page>
    );
  }

  if (!activity) {
    if (isLoading) {
      return (
        <Page type="record" hideHeader>
          <ContentStack>
            <WayfindingBreadcrumbs
              areaBreadcrumbs={host?.areaBreadcrumbs}
              screenBreadcrumbs={breadcrumbs(t("processing.loadingRecord"))}
            />
            <PageSkeleton kind="record" label={t("processing.loadingActivity")} hasSummary hasOutcome hasTabs />
          </ContentStack>
        </Page>
      );
    }
    return (
      <Page type="record" title={t("processing.processingActivity")} breadcrumbs={breadcrumbs(t("processing.loadError"))}>
        <PageFailure
          kind="load"
          title={t("processing.recordFailed")}
          action={<RetryButton onClick={refetch} />}
        />
      </Page>
    );
  }

  const displayDpiaStatus = effectiveDpiaStatus(
    activity.dpiaStatus,
    matchingCurrentDpia(detail.latestScreening, detail.latestDpia),
  );
  // A DPIA the activity no longer needs is read, not edited.
  const dpiaToEdit = detail.waitingDpia && detail.latestScreening?.outcome === "not_required" ? null : editableDpia(detail);
  const dpiaDraft = openDpiaDraft(activity.id, linked.data?.records);
  const updatesDpia = dpiaToEdit !== null || fullFormDpia(activity.id, linked.data?.records) !== undefined;
  const activeLinkedPeek = overlay === null ? linkedPeek : null;

  const menuItems: MoreMenuProps["items"] =
    activity.status === "active"
      ? [
          { label: t("processing.markReviewed"), onClick: () => openOverlay("review") },
          { label: t("processing.changeInterval"), onClick: () => openOverlay("interval") },
          { label: t("processing.screen"), onClick: () => openOverlay("screen") },
          ...(displayDpiaStatus === "required" || displayDpiaStatus === "completed" || dpiaToEdit !== null || dpiaDraft
            ? [{
                label: dpiaDraft ? t("processing.continueDpiaDraft") : updatesDpia || displayDpiaStatus === "completed" ? t("processing.updateDpia") : t("processing.recordDpia"),
                onClick: () => openOverlay("dpia"),
              }]
            : []),
          { type: "divider" as const },
          {
            label: t("processing.retire"),
            variant: "destructive" as const,
            onClick: () => { setStatusError(""); openOverlay("retire"); },
          },
        ]
      : [
          {
            label: t("processing.reactivate"),
            onClick: () => { setStatusError(""); openOverlay("reactivate"); },
          },
        ];

  const overlays = (
    <>
      <OverlayPresence value={activeLinkedPeek}>
        {(target) => (
          <ProcessingActivityLinkedPeek
            access={access}
            target={target}
            originLabel={activity.name}
            onAccessChange={onAccessChange}
            onClose={() => setLinkedPeek(null)}
          />
        )}
      </OverlayPresence>

      <OverlayPresence value={overlay === "edit"}>
        <ProcessingActivityFormDrawer
          access={access}
          activity={activity}
          onClose={() => setOverlay(null)}
          onSaved={() => setOverlay(null)}
          onAccessChange={onAccessChange}
        />
      </OverlayPresence>

      <OverlayPresence value={overlay === "screen"}>
        <DpiaScreeningDrawer
          access={access}
          activity={activity}
          latestScreening={detail.waitingScreening ?? detail.latestScreening}
          onClose={() => setOverlay(null)}
          onSaved={() => setOverlay(null)}
          onAccessChange={onAccessChange}
        />
      </OverlayPresence>

      <OverlayPresence value={overlay === "dpia"}>
        <ActivityDpiaDrawer
          access={access}
          activity={activity}
          latestDpia={dpiaToEdit}
          onClose={() => setOverlay(null)}
          onSaved={() => setOverlay(null)}
          onAccessChange={onAccessChange}
        />
      </OverlayPresence>

      <OverlayPresence value={overlay === "review"}>
        <MarkReviewedDialog
          access={access}
          activity={activity}
          onClose={() => setOverlay(null)}
          onSaved={() => setOverlay(null)}
          onAccessChange={onAccessChange}
        />
      </OverlayPresence>

      <OverlayPresence value={overlay === "interval"}>
        <ChangeReviewIntervalDialog
          access={access}
          activity={activity}
          onClose={() => setOverlay(null)}
          onSaved={() => setOverlay(null)}
          onAccessChange={onAccessChange}
        />
      </OverlayPresence>

      <OverlayPresence value={overlay === "retire"}>
        <ConfirmDialog
          onClose={() => setOverlay(null)}
          title={t("processing.retireTitle", { name: activity.name })}
          description={t("processing.retireHint")}
          error={statusError ? t(statusError) : undefined}
          actionLabel={t("processing.retire")}
          cancelLabel={t("actions.cancel")}
          isBusy={statusMutation.isPending}
          onConfirm={() => void confirmStatusChange(activity, "retired")}
        />
      </OverlayPresence>

      <OverlayPresence value={overlay === "reactivate"}>
        <ConfirmDialog
          onClose={() => setOverlay(null)}
          title={t("processing.reactivateTitle", { name: activity.name })}
          description={t("processing.reactivateHint")}
          error={statusError ? t(statusError) : undefined}
          actionLabel={t("processing.reactivate")}
          actionVariant="primary"
          cancelLabel={t("actions.cancel")}
          isBusy={statusMutation.isPending}
          onConfirm={() => void confirmStatusChange(activity, "active")}
        />
      </OverlayPresence>
    </>
  );

  return (
    <Page
      type="record"
      breadcrumbs={breadcrumbs()}
      title={activity.name}
      status={<ActivityLifecycleText status={activity.status} />}
      summary={activity.purpose}
      headingRef={headingRef}
      primaryAction={
        activity.status === "active" ? (
          <Button label={t("processing.edit")} variant="primary" onClick={() => openOverlay("edit")} />
        ) : undefined
      }
      secondaryActions={
        <MoreMenu label={t("processing.moreActions", { name: activity.name })} alignment="end" items={menuItems} />
      }
      notice={isError ? (
        <PageFailure
          kind="refresh"
          announcement="alert"
          title={t("processing.recordRefreshFailed")}
          description={t("processing.lastRecord")}
          action={<RetryButton onClick={refetch} />}
        />
      ) : undefined}
      tabs={(
        <TabList
          role="tablist"
          value={activeTab}
          onChange={(value) => setTab(value as ProcessingActivityRecordTab)}
          aria-label={t("processing.sections")}
        >
          <Tab
            id="processing-activity-tab-details"
            value="details"
            label={t("processing.details")}
            panelId="processing-activity-panel-details"
          />
          <Tab
            id="processing-activity-tab-dpia"
            value="dpia"
            label={t("processing.dpia")}
            endContent={<TabCount value={assessments} hasMore={hasMore} />}
            panelId="processing-activity-panel-dpia"
          />
          <Tab
            id="processing-activity-tab-revisions"
            value="revisions"
            label={t("processing.revisions")}
            panelId="processing-activity-panel-revisions"
            endContent={<TabCount value={activity.revision} />}
          />
          <Tab
            id="processing-activity-tab-activity"
            value="activity"
            label={t("processing.eventLog")}
            endContent={<TabCount value={historyPending ? undefined : activity.revision + screenings.screenings.length + dpias.records.length} hasMore={screenings.hasMore || dpias.hasMore} />}
            panelId="processing-activity-panel-activity"
          />
        </TabList>
      )}
      facts={(
        <Facts placement="page">
          <MetadataListItem label={t("processing.role")}>
            <Text>{t(processingRoleKeys[activity.role])}</Text>
          </MetadataListItem>
          <MetadataListItem label={t("processing.owner")}>
            <OwnerField
              access={access}
              owner={activity.ownerActive ? activity.owner : null}
              canChange={activity.status === "active"}
              onSave={(memberId, requestId) => ownerSave.save(activity, memberId, requestId)}
              onReload={() => ownerSave.reload(activity.id)}
              onAuthFailure={onAccessChange}
            />
          </MetadataListItem>
          <MetadataListItem label={t("processing.dpia")}>
            <DpiaStatusText status={displayDpiaStatus} stale={activity.dpiaScreeningStale} />
          </MetadataListItem>
          <MetadataListItem label={t("processing.nextReview")}>
            <ActivityReviewText activity={activity} />
          </MetadataListItem>
        </Facts>
      )}
      plainFacts
      leadFacts={[t("processing.owner"), t("processing.nextReview")]}
      overlays={overlays}
    >
      <TabPanel
        id={`processing-activity-panel-${activeTab}`}
        aria-labelledby={`processing-activity-tab-${activeTab}`}
      >
        {activeTab === "details" && <ActivityOutcome detail={detail} onSelectTab={setTab} />}
        {activeTab === "details" && (
          <DetailsTab
            activity={activity}
            useHeavyPeek={useHeavyPeek}
            activeLinkedPeek={activeLinkedPeek}
            onOpenLinked={handleOpenLinked}
          />
        )}
        {(activeTab === "details" || activeTab === "dpia") && (
          <>
            <LinkedAssessments kind="dpia" access={access} activity={activity.id} />
            <LinkedAssessments kind="transfer" access={access} activity={activity.id} />
          </>
        )}
        {activeTab === "dpia" && (
          <DpiaTab
            access={access}
            activity={activity}
            latestScreening={detail.latestScreening}
            latestDpia={detail.latestDpia}
            waitingScreening={detail.waitingScreening}
            waitingDpia={detail.waitingDpia}
            dpiaDraft={dpiaDraft}
            updatesDpia={updatesDpia}
            useHeavyPeek={useHeavyPeek}
            activeLinkedPeek={activeLinkedPeek}
            onOpenScreening={() => openOverlay("screen")}
            onOpenDpia={() => openOverlay("dpia")}
            onOpenLinked={handleOpenLinked}
          />
        )}
        {activeTab === "revisions" && (
          <Region title={t("processing.revisionHistory")}>
            <ProcessingActivityRevisions
              access={access}
              activityId={activity.id}
              onAccessChange={onAccessChange}
            />
          </Region>
        )}
        {activeTab === "activity" && (
          <ActivityTab access={access} activityId={activity.id} />
        )}
      </TabPanel>
    </Page>
  );
}
