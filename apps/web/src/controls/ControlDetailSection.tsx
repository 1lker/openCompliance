import { useTranslation } from "react-i18next";
import { CommentCount } from "../comments/CommentCount";
import { TabCount } from "../ui/layout/TabCount";
import { Heading } from "@astryxdesign/core/Heading";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Tab, TabList } from "@astryxdesign/core/TabList";
import { Text } from "@astryxdesign/core/Text";
import { useQueryClient } from "@tanstack/react-query";
import { type RefObject, useCallback, useEffect, useMemo, useState } from "react";
import type { WorkspaceAccess } from "../api";
import ControlReviews, { type ControlSchedule } from "../control-reviews/ControlReviews";
import ControlEvidenceItems from "../evidence-items/ControlEvidenceItems";
import { evidenceItemKeys } from "../evidence-items/queryKeys";
import { MemberPerson } from "../people/useMemberPeople";
import ControlScopeAssignments from "../program-scope/ControlScopeAssignments";
import { DateText } from "../ui/DateText";
import { useRecordTitle } from "../ui/documentTitle";
import { ContentStack, Facts, InlineFacts, MachineText, Region, TabPanel, TightStack, useTabPanelIds } from "../ui/layout";
import { OutcomeBody, OutcomePanel, OutcomeSection } from "../ui/layout/OutcomePanel";
import { CodeTags, FactLines, LateFact } from "../ui/layout/RowFacts";
import { formatCount, formatLateness } from "../ui/format";
import { SegmentedBar, type BarSegment } from "../ui/SegmentedBar";
import { translate } from "../i18n/controlsFrameworks";
import { StatusMark } from "../ui/status/StatusMark";
import { WrittenText } from "../ui/WrittenText";
import { changesControl } from "../workspace-session/capabilities";
import RecordComments from "../comments/RecordComments";
import ControlActivity from "./ControlActivity";
import ControlAutomatedRule from "./ControlAutomatedRule";
import ControlDocumentPins from "./ControlDocumentPins";
import ControlEvidence from "./ControlEvidence";
import ControlEvidencePeriods from "./ControlEvidencePeriods";
import ControlEvidenceRequests from "./ControlEvidenceRequests";
import { applicabilityLabel, formatReviewInterval, nextReviewDate } from "./ControlFields";
import ControlFrameworkReferences from "./ControlFrameworkReferences";
import { totalChecks } from "./ControlHealthMark";
import { controlSentence } from "./controlSentence";
import ControlHistory from "./ControlHistory";
import ControlManualEvidence from "./ControlManualEvidence";
import ControlPolicies from "./ControlPolicies";
import ControlProwlerEvidence from "./ControlProwlerEvidence";
import { ManualEvidenceCompactContext } from "./ManualEvidenceDetails";
import { evidenceLabelParts } from "./evidenceType";
import { invalidateRequestsCoveredByEvidence } from "./invalidateCoveredRequests";
import { sectionCount, CONTROL_TAB_LABELS, controlTabs, isControlTab, type ControlTab } from "./links";
import { useControlSectionLevel } from "./outline";
import type { Control, ControlHealth } from "./transport";
import { useControlProof, type ControlProof } from "./useControlProof";

export type StaleControlPins = {
  manual: Set<string>;
  prowler: Set<string>;
  requests: Set<string>;
  framework: Set<string>;
  scope: Set<string>;
  markManual: (pin: string) => void;
  markProwler: (pin: string) => void;
  markRequests: (pin: string) => void;
  markFramework: (pin: string) => void;
  markScope: (pin: string) => void;
};

function addPin(pins: Set<string>, pin: string) {
  if (pins.has(pin)) return pins;
  return new Set([...pins, pin]);
}

export function useStaleControlPins(): StaleControlPins {
  const [manual, setManual] = useState<Set<string>>(() => new Set());
  const [prowler, setProwler] = useState<Set<string>>(() => new Set());
  const [requests, setRequests] = useState<Set<string>>(() => new Set());
  const [framework, setFramework] = useState<Set<string>>(() => new Set());
  const [scope, setScope] = useState<Set<string>>(() => new Set());

  const markManual = useCallback((pin: string) => setManual((pins) => addPin(pins, pin)), []);
  const markProwler = useCallback((pin: string) => setProwler((pins) => addPin(pins, pin)), []);
  const markRequests = useCallback((pin: string) => setRequests((pins) => addPin(pins, pin)), []);
  const markFramework = useCallback((pin: string) => setFramework((pins) => addPin(pins, pin)), []);
  const markScope = useCallback((pin: string) => setScope((pins) => addPin(pins, pin)), []);

  return { manual, prowler, requests, framework, scope, markManual, markProwler, markRequests, markFramework, markScope };
}

/** How many requirement codes the facts name before they count the rest; the Mappings tab has them all. */
const FACT_CODES = 6;

/** `add_missing` adds evidence to the first item that waits for some; `add_item` defines a new item. */
export type EvidenceAddKind = "add_missing" | "add_item" | "pin_doc" | "link_check" | "record_manual";

/** Who owns the control, when it is reviewed, what it is mapped to and which revision this is, beside every tab. */
export function ControlFactsStrip({ control }: { control: Control }) {
  const { t } = useTranslation("controls-frameworks");
  const date = nextReviewDate(control);
  const late = date && control.reviewState === "overdue" ? formatLateness(date, new Date().toISOString()) ?? t("overdue") : null;
  const codes = control.requirementRefs ?? [];
  const { health } = control;
  // Checks without an evidence date do not all pass: what they show is on the page, and "No evidence" would be wrong.
  const saysEvidence = !control.retirement && health && (health.evidenceDate || totalChecks(health) === 0);
  return (
    <Facts placement="page" aria-label={t("controlFacts")}>
      <MetadataListItem label={t("owner")}>
        <MemberPerson person={control.owner} operator={control.ownerActive} />
      </MetadataListItem>
      {/* A retired control's sentence says only that; one that is excluded as well says it here. */}
      {control.retirement && control.applicability === "excluded" && (
        <MetadataListItem label={t("applicability")}>{applicabilityLabel(control)}</MetadataListItem>
      )}
      {!control.retirement && (
        <MetadataListItem label={t("reviewDue")}>
          <FactLines lines={[
            date ? <DateText value={date} /> : t("noReviewDate"),
            // An excluded control still says that its date has passed, but not as something to catch up on.
            late && (control.applicability === "excluded" ? late : <LateFact>{late}</LateFact>),
            control.reviewState === "due_soon" && control.applicability !== "excluded" && <StatusMark form="plain" icon="clock" label={t("dueSoon")} size="supporting" />,
            formatReviewInterval(control.reviewIntervalMonths),
          ]} />
        </MetadataListItem>
      )}
      {saysEvidence && (
        <MetadataListItem label={t(health.state === "due_soon" ? "evidenceDue" : "latestEvidence")}>
          {health.evidenceDate ? <DateText value={health.evidenceDate} /> : t("noneForRevision")}
        </MetadataListItem>
      )}
      <MetadataListItem label={t("requirements")}>
        {codes.length > 0 ? <CodeTags codes={codes} max={FACT_CODES} isWrapping /> : t("noneMapped")}
      </MetadataListItem>
      <MetadataListItem label={t("revision")}>
        <FactLines lines={[formatCount(control.revision), <DateText value={control.revisedAt} />]} />
      </MetadataListItem>
    </Facts>
  );
}

/** Whether a control's checks are drawn as a bar: each part of the total its health counts, failures first. */
function checkSegments(health: ControlHealth, { testsWithoutResult, status }: ControlProof): BarSegment[] {
  return [
    { label: translate("failed"), count: health.failedChecks, variant: "error" as const },
    { label: translate("insufficientEvidence"), count: health.insufficientChecks, variant: "info" as const },
    { label: translate("checkNotReported"), count: health.notReportedChecks, variant: "neutral" as const },
    // Not green while a required document is missing, or while the tests are unread and one without a result can be missing here.
    { label: translate("passed"), count: health.passedChecks, variant: status === "ready" && health.missingRequiredItems === 0 ? "success" as const : "neutral" as const },
    { label: translate("noCurrentResult"), count: testsWithoutResult, variant: "neutral" as const },
  ].filter((segment) => segment.count > 0);
}

/** Where the control stands, first on its page: the sentence and, when checks run, their results as one bar. */
function ControlPanel({ control, proof }: { control: Control; proof: ControlProof }) {
  const { health } = control;
  const isCounted = health && !control.retirement && control.applicability !== "excluded" && totalChecks(health) > 0;
  return (
    <OutcomePanel isSlim {...controlSentence(control, proof)}>
      {isCounted && <SegmentedBar isLead tone="solid" total={totalChecks(health) + proof.testsWithoutResult} segments={checkSegments(health, proof)} />}
    </OutcomePanel>
  );
}

function ControlDefinitionDetails({ control }: { control: Control }) {
  const { t } = useTranslation("controls-frameworks");
  const sectionLevel = useControlSectionLevel();
  const showApplicability = control.applicability === "excluded" || Boolean(control.applicabilityRationale);
  return (
    <Region title={t("definition")} level={sectionLevel} headingId="control-definition-heading">
      <Facts aria-label={t("definition")}>
        <MetadataListItem label={t("objective")}>
          <WrittenText>{control.objective}</WrittenText>
        </MetadataListItem>
        <MetadataListItem label={t("scope")}>
          <WrittenText>{control.scope}</WrittenText>
        </MetadataListItem>
        <MetadataListItem label={t("evidenceType")}>
          <InlineFacts tone="body" items={evidenceLabelParts(control)} />
        </MetadataListItem>
        {control.externalCode && (
          <MetadataListItem label={t("externalCode")}>
            <MachineText as="span">{control.externalCode}</MachineText>
          </MetadataListItem>
        )}
        {control.evidenceCadence === "periodic_manual" && control.evidenceAssignee && (
          <MetadataListItem label={t("evidenceAssignee")}>
            <MemberPerson person={control.evidenceAssignee} />
          </MetadataListItem>
        )}
        {showApplicability && (
          <MetadataListItem label={t("applicability")}>
            {control.applicabilityRationale ? (
              <TightStack>
                <Text>{applicabilityLabel(control)}</Text>
                <WrittenText color="secondary">{control.applicabilityRationale}</WrittenText>
              </TightStack>
            ) : (
              applicabilityLabel(control)
            )}
          </MetadataListItem>
        )}
      </Facts>
    </Region>
  );
}

export default function ControlDetailSection({
  access,
  control,
  openedFromRevision,
  activeTab,
  onTabChange,
  pendingReviewOpen = false,
  onReviewOpenHandled,
  onRecordReview,
  pendingIntervalOpen = false,
  onIntervalOpenHandled,
  reviewInHeader = false,
  reviewFocusTarget,
  pendingEvidenceAction = null,
  onEvidenceActionHandled,
  evidenceAddInHeader = false,
  titleInPageHeader = false,
  tabsInPageHeader = false,
  factsInPageHeader = false,
  stalePins,
  onAccessError,
  onReloadControl,
  onRefreshControl,
  onControlChange,
}: {
  access: WorkspaceAccess;
  control: Control;
  openedFromRevision?: number;
  activeTab?: ControlTab;
  onTabChange?: (tab: ControlTab) => void;
  pendingReviewOpen?: boolean;
  onReviewOpenHandled?: () => void;
  /** Opens the review drawer from the row of a late review. */
  onRecordReview?: () => void;
  pendingIntervalOpen?: boolean;
  onIntervalOpenHandled?: () => void;
  reviewInHeader?: boolean;
  reviewFocusTarget?: RefObject<HTMLButtonElement | null>;
  pendingEvidenceAction?: EvidenceAddKind | null;
  onEvidenceActionHandled?: () => void;
  evidenceAddInHeader?: boolean;
  titleInPageHeader?: boolean;
  tabsInPageHeader?: boolean;
  factsInPageHeader?: boolean;
  stalePins: StaleControlPins;
  onAccessError: (failure: unknown) => boolean;
  onReloadControl: (signal: AbortSignal) => Promise<Control | undefined>;
  onRefreshControl?: () => void;
  onControlChange: (change: ControlSchedule | Control) => void;
}) {
  const { t } = useTranslation("controls-frameworks");
  useRecordTitle(control.title);
  const queryClient = useQueryClient();
  const [localTab, setLocalTab] = useState<ControlTab>("evidence");
  const [documentPinsGeneration, setDocumentPinsGeneration] = useState(0);
  const [linkedChecksGeneration, setLinkedChecksGeneration] = useState(0);
  const [requestsGeneration, setRequestsGeneration] = useState(0);
  const [evidenceGeneration, setEvidenceGeneration] = useState(0);
  const [addItemSignal, setAddItemSignal] = useState(0);
  const [addMissingSignal, setAddMissingSignal] = useState(0);
  const [pinDocSignal, setPinDocSignal] = useState(0);
  const [linkCheckSignal, setLinkCheckSignal] = useState(0);
  const [recordManualSignal, setRecordManualSignal] = useState(0);
  const tab = activeTab ?? localTab;
  const { tabId, panelId } = useTabPanelIds<ControlTab>();
  const selectTab = onTabChange ?? setLocalTab;
  const canChange = !control.retirement && changesControl(access, control);

  useEffect(() => {
    if (!pendingEvidenceAction || tab !== "evidence" || !canChange) return;
    if (pendingEvidenceAction === "add_missing") setAddMissingSignal((n) => n + 1);
    else if (pendingEvidenceAction === "add_item") setAddItemSignal((n) => n + 1);
    else if (pendingEvidenceAction === "pin_doc") setPinDocSignal((n) => n + 1);
    else if (pendingEvidenceAction === "link_check") setLinkCheckSignal((n) => n + 1);
    else setRecordManualSignal((n) => n + 1);
    onEvidenceActionHandled?.();
  }, [pendingEvidenceAction, tab, canChange, onEvidenceActionHandled]);

  const pin = `${control.id}:${control.revision}`;
  const { markProwler } = stalePins;
  const markProwlerStale = useCallback(() => markProwler(pin), [markProwler, pin]);
  const refreshEvidence = useCallback(() => {
    setEvidenceGeneration((n) => n + 1);
    onRefreshControl?.();
  }, [onRefreshControl]);
  const proof = useControlProof({
    access,
    control,
    isEnabled: tab === "evidence",
    onAccessError,
    onRecordReview: canChange ? onRecordReview : undefined,
    onOpenReviews: () => selectTab("details"),
  });
  // Evidence added or linked from any region can cover the period an open request asks for, which closes the request:
  // the Evidence requests region reads its list again, and so does everything else that shows the request. The region's
  // own changes already update its list.
  const handleEvidenceChanged = useCallback(() => {
    setRequestsGeneration((n) => n + 1);
    invalidateRequestsCoveredByEvidence(queryClient, access, [control.id]);
    refreshEvidence();
  }, [access, control.id, queryClient, refreshEvidence]);
  const handleItemEvidenceChange = useCallback((source: "document" | "check") => {
    if (source === "document") setDocumentPinsGeneration((n) => n + 1);
    else setLinkedChecksGeneration((n) => n + 1);
    handleEvidenceChanged();
  }, [handleEvidenceChanged]);
  const handlePeriodEvidenceChange = useCallback((source: "document" | "request") => {
    if (source === "document") setDocumentPinsGeneration((n) => n + 1);
    handleEvidenceChanged();
  }, [handleEvidenceChanged]);
  const handleCheckLinked = useCallback(() => {
    void queryClient.invalidateQueries({ queryKey: evidenceItemKeys.control(access, control.id), exact: true });
    handleEvidenceChanged();
  }, [access, control.id, handleEvidenceChanged, queryClient]);

  const extraAddActions = useMemo(() => (canChange && !evidenceAddInHeader ? [
    { label: t("pinDocument"), onClick: () => setPinDocSignal((n) => n + 1) },
    { label: t("linkCheck"), onClick: () => setLinkCheckSignal((n) => n + 1) },
    { label: t("recordManualEvidence"), onClick: () => setRecordManualSignal((n) => n + 1) },
  ] : undefined), [canChange, evidenceAddInHeader, t]);

  const tabRegions = (
    <>
      {tab === "evidence" && (
        <>
          <ControlPanel control={{ ...control, health: proof.health }} proof={proof} />
          <OutcomeBody>
          {control.applicability === "excluded" && control.applicabilityRationale && (
            <OutcomeSection title={t("applicabilityRationale")}>
              <WrittenText>{control.applicabilityRationale}</WrittenText>
            </OutcomeSection>
          )}
          <ControlEvidenceItems
            key={`evidence-items:${control.id}`}
            access={access}
            controlId={control.id}
            controlInterval={control.evidenceInterval}
            canChange={canChange}
            isRetired={Boolean(control.retirement)}
            isOutOfScope={control.applicability === "excluded"}
            others={proof}
            hideAddMenu={evidenceAddInHeader}
            openAddItemSignal={addItemSignal}
            openAddMissingSignal={addMissingSignal}
            extraAddActions={extraAddActions}
            onAccessError={onAccessError}
            onEvidenceChange={handleItemEvidenceChange}
            onItemsChange={refreshEvidence}
          />
          {control.evidenceCadence === "periodic_manual" && (
            <ControlEvidencePeriods
              key={`periods:${pin}`}
              access={access}
              control={control}
              refreshToken={evidenceGeneration}
              onAccessError={onAccessError}
              onEvidenceChange={handlePeriodEvidenceChange}
            />
          )}
          <ControlEvidence
            key={pin}
            access={access}
            control={control}
            historicControlRevision={openedFromRevision}
            refreshToken={linkedChecksGeneration}
            openLinkSignal={linkCheckSignal}
            hideWhenEmpty
            onAccessError={onAccessError}
            onReloadControl={onReloadControl}
            onEvidenceChange={handleCheckLinked}
          />
          <ManualEvidenceCompactContext.Provider value={true}>
            <ControlEvidenceRequests
              key={`requests:${pin}`}
              access={access}
              control={control}
              refreshToken={requestsGeneration}
              needsReload={stalePins.requests.has(pin)}
              onAccessError={onAccessError}
              onReloadControl={onReloadControl}
              onStaleControl={() => stalePins.markRequests(pin)}
              onEvidenceChange={refreshEvidence}
            />
          </ManualEvidenceCompactContext.Provider>
          <ControlManualEvidence
            key={`manual:${pin}`}
            access={access}
            control={control}
            needsReload={stalePins.manual.has(pin)}
            openRecordSignal={recordManualSignal}
            hideWhenEmpty
            onAccessError={onAccessError}
            onReloadControl={onReloadControl}
            onStaleControl={() => stalePins.markManual(pin)}
            onEvidenceChange={handleEvidenceChanged}
          />
          <ControlDocumentPins
            key={`documents:${pin}`}
            access={access}
            control={control}
            refreshToken={documentPinsGeneration}
            openPinSignal={pinDocSignal}
            hideWhenEmpty
            onAccessError={onAccessError}
            onEvidenceChange={handleEvidenceChanged}
          />
          <ControlProwlerEvidence
            key={`prowler:${pin}`}
            access={access}
            control={control}
            needsReload={stalePins.prowler.has(pin)}
            onAccessError={onAccessError}
            onReloadControl={onReloadControl}
            onStaleControl={markProwlerStale}
          />
          <OutcomeSection title={t("whatThisControlDoes")}>
            <WrittenText>{control.objective}</WrittenText>
          </OutcomeSection>
          </OutcomeBody>
        </>
      )}
      {tab === "details" && (
        <>
          <ControlDefinitionDetails control={control} />
          {control.automatedRule && (
            <ControlAutomatedRule
              key={control.automatedRule}
              access={access}
              rule={control.automatedRule}
              hasLinkedChecks={Boolean(control.health?.latestCheckResult)}
              onAccessError={onAccessError}
            />
          )}
          <ControlReviews
            key={`reviews:${control.id}`}
            access={access}
            control={control}
            canChange={canChange}
            reviewInHeader={reviewInHeader}
            reviewFocusTarget={reviewFocusTarget}
            pendingReviewOpen={pendingReviewOpen}
            onReviewOpenHandled={onReviewOpenHandled}
            pendingIntervalOpen={pendingIntervalOpen}
            onIntervalOpenHandled={onIntervalOpenHandled}
            onAccessError={onAccessError}
            onReloadControl={onReloadControl}
            onControlChange={onControlChange}
            onRefreshEvidence={refreshEvidence}
            onRefreshControl={onRefreshControl}
          />
        </>
      )}
      {tab === "mappings" && (
        <>
          <ControlFrameworkReferences
            key={`framework:${pin}`}
            onMappingChange={onRefreshControl}
            access={access}
            control={control}
            needsReload={stalePins.framework.has(pin)}
            onAccessError={onAccessError}
            onReloadControl={onReloadControl}
            onStaleControl={() => stalePins.markFramework(pin)}
          />
          <ControlPolicies
            key={`policies:${control.id}`}
            onMappingChange={onRefreshControl}
            access={access}
            controlId={control.id}
            controlTitle={control.title}
            isRetired={Boolean(control.retirement)}
            onAccessError={onAccessError}
          />
          <ControlScopeAssignments
            key={`scope:${pin}`}
            onMappingChange={onRefreshControl}
            access={access}
            control={control}
            needsReload={stalePins.scope.has(pin)}
            onAccessError={onAccessError}
            onReloadControl={onReloadControl}
            onStaleControl={() => stalePins.markScope(pin)}
          />
        </>
      )}
      {tab === "history" && (
        <ControlHistory
          key={pin}
          access={access}
          controlId={control.id}
          onAccessError={onAccessError}
        />
      )}
      {tab === "activity" && (
        <ControlActivity
          key={`activity:${control.id}`}
          access={access}
          controlId={control.id}
          onAccessError={onAccessError}
        />
      )}
      {tab === "comments" && (
        <RecordComments
          key={`comments:${control.id}`}
          access={access}
          kind="control"
          recordId={control.id}
          onAccessError={onAccessError}
        />
      )}
    </>
  );

  if (titleInPageHeader && tabsInPageHeader && factsInPageHeader) {
    return tabRegions;
  }

  return (
    <ContentStack
      as="section"
      aria-labelledby={titleInPageHeader ? undefined : "control-detail-heading"}
      aria-label={titleInPageHeader ? control.title : undefined}
    >
      {!titleInPageHeader && (
        <TightStack>
          <Heading level={2} id="control-detail-heading" tabIndex={-1}>{control.title}</Heading>
          <Text as="p" color="secondary">{t("revisionNumber", { value: control.revision })}</Text>
        </TightStack>
      )}
      {!factsInPageHeader && <ControlFactsStrip control={control} />}
      {!tabsInPageHeader && (
        <TabList
          role="tablist"
          value={tab}
          onChange={(value) => { if (isControlTab(value)) selectTab(value); }}
          hasDivider
          aria-label={t("controlSections")}
        >
          {controlTabs(access).map((item) => (
            <Tab
              key={item}
              id={tabId(item)}
              panelId={panelId(item)}
              value={item}
              label={CONTROL_TAB_LABELS[item]}
              endContent={item === "comments"
                ? <CommentCount access={access} kind="control" recordId={control.id} />
                : <TabCount value={sectionCount(control, item)} />}
            />
          ))}
        </TabList>
      )}
      {tabsInPageHeader ? (
        <ContentStack>{tabRegions}</ContentStack>
      ) : (
        <TabPanel id={panelId(tab)} aria-labelledby={tabId(tab)}>{tabRegions}</TabPanel>
      )}
    </ContentStack>
  );
}
