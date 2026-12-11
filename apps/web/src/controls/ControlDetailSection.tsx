import { Heading } from "@astryxdesign/core/Heading";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Tab, TabList } from "@astryxdesign/core/TabList";
import { Text } from "@astryxdesign/core/Text";
import { useQueryClient } from "@tanstack/react-query";
import { type ReactNode, type RefObject, useCallback, useState } from "react";
import type { WorkspaceAccess } from "../api";
import ControlReviews, { type ControlSchedule } from "../control-reviews/ControlReviews";
import ControlEvidenceItems from "../evidence-items/ControlEvidenceItems";
import { evidenceItemKeys } from "../evidence-items/queryKeys";
import { MemberPerson } from "../people/useMemberPeople";
import ControlScopeAssignments from "../program-scope/ControlScopeAssignments";
import { DateText } from "../ui/DateText";
import { useRecordTitle } from "../ui/documentTitle";
import { ContentStack, Facts, MachineText, Region, TightStack } from "../ui/layout";
import { DueText, type TimeState } from "../ui/status/DueText";
import { FreshnessText } from "../ui/status/FreshnessText";
import { WrittenText } from "../ui/WrittenText";
import { changesControl } from "../workspace-session/capabilities";
import ControlActivity from "./ControlActivity";
import ControlAutomatedRule from "./ControlAutomatedRule";
import ControlDocumentPins from "./ControlDocumentPins";
import ControlEvidence from "./ControlEvidence";
import ControlEvidencePeriods from "./ControlEvidencePeriods";
import ControlEvidenceRequests from "./ControlEvidenceRequests";
import { applicabilityLabel } from "./ControlFields";
import ControlFrameworkReferences from "./ControlFrameworkReferences";
import ControlHistory from "./ControlHistory";
import ControlManualEvidence from "./ControlManualEvidence";
import ControlPolicies from "./ControlPolicies";
import ControlProwlerEvidence from "./ControlProwlerEvidence";
import { evidenceLabel, evidenceTypeLabel } from "./evidenceType";
import { CONTROL_TAB_LABELS, CONTROL_TABS, isControlTab, type ControlTab } from "./links";
import { useControlSectionLevel } from "./outline";
import type { Control } from "./transport";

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

function reviewDueState(control: Control): TimeState {
  if (control.reviewState === "overdue") return "overdue";
  if (control.reviewState === "due_soon") return "due_soon";
  return "none";
}

export function ControlFactsStrip({ control }: { control: Control }) {
  const nextReviewDate = control.reviewDueOn === undefined ? control.nextReviewOn : control.reviewDueOn;
  return (
    <Facts aria-label="Control facts">
      <MetadataListItem label="Owner">
        <MemberPerson person={control.owner} operator={control.ownerActive} />
      </MetadataListItem>
      <MetadataListItem label="Applicability">
        {applicabilityLabel(control)}
      </MetadataListItem>
      <MetadataListItem label="Next review">
        <DueText date={nextReviewDate} state={reviewDueState(control)} noDateText="No review date" />
      </MetadataListItem>
      <MetadataListItem label="Evidence">
        {control.freshness ? (
          <FreshnessText state={control.freshness.state} date={control.freshness.date} />
        ) : (
          <Text as="span" color={control.evidenceCadence ? undefined : "secondary"}>
            {evidenceTypeLabel(control.evidenceCadence)}
          </Text>
        )}
      </MetadataListItem>
      <MetadataListItem label="Revision">
        <Text as="span" hasTabularNumbers>
          Revision {control.revision} · <DateText value={control.revisedAt} />
        </Text>
      </MetadataListItem>
    </Facts>
  );
}

function ControlDefinitionDetails({ control, hideObjective = false }: { control: Control; hideObjective?: boolean }) {
  const sectionLevel = useControlSectionLevel();
  return (
    <Region title="Definition" level={sectionLevel} headingId="control-definition-heading">
      <ContentStack>
        {!hideObjective && (
          <TightStack>
            <Text type="label" color="secondary">Objective</Text>
            <WrittenText as="p">{control.objective}</WrittenText>
          </TightStack>
        )}
        <TightStack>
          <Text type="label" color="secondary">Scope</Text>
          <WrittenText as="p">{control.scope}</WrittenText>
        </TightStack>
        {control.applicabilityRationale && (
          <TightStack>
            <Text type="label" color="secondary">Applicability rationale</Text>
            <WrittenText as="p">{control.applicabilityRationale}</WrittenText>
          </TightStack>
        )}
      </ContentStack>
      <Facts aria-label="Definition metadata">
        {control.externalCode && (
          <MetadataListItem label="External code">
            <MachineText as="span">{control.externalCode}</MachineText>
          </MetadataListItem>
        )}
        <MetadataListItem label="Evidence type">{evidenceLabel(control)}</MetadataListItem>
        {control.evidenceCadence === "periodic_manual" && control.evidenceAssignee && (
          <MetadataListItem label="Evidence assignee">
            <MemberPerson person={control.evidenceAssignee} />
          </MetadataListItem>
        )}
        <MetadataListItem label="Revised by">
          <MemberPerson person={control.revisedBy} />
        </MetadataListItem>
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
  headingRef,
  titleInPageHeader = false,
  tabsInPageHeader = false,
  factsInPageHeader = false,
  banner,
  stalePins,
  onAccessError,
  onReloadControl,
  onRefreshEvidence,
  onControlChange,
}: {
  access: WorkspaceAccess;
  control: Control;
  openedFromRevision?: number;
  activeTab?: ControlTab;
  onTabChange?: (tab: ControlTab) => void;
  headingRef?: RefObject<HTMLHeadingElement | null>;
  titleInPageHeader?: boolean;
  tabsInPageHeader?: boolean;
  factsInPageHeader?: boolean;
  banner?: ReactNode;
  stalePins: StaleControlPins;
  onAccessError: (failure: unknown) => boolean;
  onReloadControl: (signal: AbortSignal) => Promise<Control | undefined>;
  onRefreshEvidence?: () => void;
  onControlChange: (change: ControlSchedule | Control) => void;
}) {
  useRecordTitle(control.title);
  const queryClient = useQueryClient();
  const [localTab, setLocalTab] = useState<ControlTab>("evidence");
  const [documentPinsGeneration, setDocumentPinsGeneration] = useState(0);
  const [linkedChecksGeneration, setLinkedChecksGeneration] = useState(0);
  const [requestsGeneration, setRequestsGeneration] = useState(0);
  const [evidenceGeneration, setEvidenceGeneration] = useState(0);
  const tab = activeTab ?? localTab;
  const selectTab = onTabChange ?? setLocalTab;

  const pin = `${control.id}:${control.revision}`;
  const { markProwler } = stalePins;
  const markProwlerStale = useCallback(() => markProwler(pin), [markProwler, pin]);
  const handleEvidenceChanged = useCallback(() => {
    setEvidenceGeneration((n) => n + 1);
    onRefreshEvidence?.();
  }, [onRefreshEvidence]);
  const handleItemEvidenceChange = useCallback((source: "document" | "check") => {
    if (source === "document") setDocumentPinsGeneration((n) => n + 1);
    else setLinkedChecksGeneration((n) => n + 1);
    handleEvidenceChanged();
  }, [handleEvidenceChanged]);
  const handlePeriodEvidenceChange = useCallback((source: "document" | "request") => {
    if (source === "document") setDocumentPinsGeneration((n) => n + 1);
    else setRequestsGeneration((n) => n + 1);
    handleEvidenceChanged();
  }, [handleEvidenceChanged]);
  const handleCheckLinked = useCallback(() => {
    void queryClient.invalidateQueries({ queryKey: evidenceItemKeys.control(access, control.id), exact: true });
    handleEvidenceChanged();
  }, [access, control.id, handleEvidenceChanged, queryClient]);

  const tabRegions = (
    <>
      {tab === "evidence" && (
        <>
          <ControlEvidenceItems key={`evidence-items:${control.id}`} access={access} controlId={control.id}
            canChange={changesControl(access, control)} onAccessError={onAccessError}
            onEvidenceChange={handleItemEvidenceChange} />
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
            onAccessError={onAccessError}
            onReloadControl={onReloadControl}
            onEvidenceChange={handleCheckLinked}
          />
          <ControlEvidenceRequests
            key={`requests:${pin}`}
            access={access}
            control={control}
            refreshToken={requestsGeneration}
            needsReload={stalePins.requests.has(pin)}
            onAccessError={onAccessError}
            onReloadControl={onReloadControl}
            onStaleControl={() => stalePins.markRequests(pin)}
            onEvidenceChange={handleEvidenceChanged}
          />
          <ControlManualEvidence
            key={`manual:${pin}`}
            access={access}
            control={control}
            needsReload={stalePins.manual.has(pin)}
            onAccessError={onAccessError}
            onReloadControl={onReloadControl}
            onStaleControl={() => stalePins.markManual(pin)}
            onEvidenceChange={handleEvidenceChanged}
          />
          <ControlDocumentPins key={`documents:${pin}`} access={access} control={control}
            refreshToken={documentPinsGeneration} onAccessError={onAccessError}
            onEvidenceChange={handleEvidenceChanged} />
          <ControlProwlerEvidence
            key={`prowler:${pin}`}
            access={access}
            control={control}
            needsReload={stalePins.prowler.has(pin)}
            onAccessError={onAccessError}
            onReloadControl={onReloadControl}
            onStaleControl={markProwlerStale}
          />
        </>
      )}
      {tab === "details" && (
        <>
          <ControlDefinitionDetails control={control} hideObjective={titleInPageHeader} />
          {control.automatedRule && (
            <ControlAutomatedRule key={control.automatedRule} access={access} rule={control.automatedRule} onAccessError={onAccessError} />
          )}
          <ControlReviews key={`reviews:${control.id}`} access={access} control={control}
            canChange={changesControl(access, control)} onAccessError={onAccessError}
            onReloadControl={onReloadControl} onControlChange={onControlChange} />
        </>
      )}
      {tab === "mappings" && (
        <>
          <ControlFrameworkReferences
            key={`framework:${pin}`}
            access={access}
            control={control}
            needsReload={stalePins.framework.has(pin)}
            onAccessError={onAccessError}
            onReloadControl={onReloadControl}
            onStaleControl={() => stalePins.markFramework(pin)}
          />
          <ControlPolicies key={`policies:${control.id}`} access={access} controlId={control.id} onAccessError={onAccessError} />
          <ControlScopeAssignments
            key={`scope:${pin}`}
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
          <Heading level={2} id="control-detail-heading" tabIndex={-1} ref={headingRef}>{control.title}</Heading>
          <Text as="p" color="secondary">Revision {control.revision}</Text>
        </TightStack>
      )}
      {banner}
      {!factsInPageHeader && <ControlFactsStrip control={control} />}
      {!tabsInPageHeader && (
        <TabList
          value={tab}
          onChange={(value) => { if (isControlTab(value)) selectTab(value); }}
          hasDivider
          aria-label="Control sections"
        >
          {CONTROL_TABS.map((item) => (
            <Tab key={item} value={item} label={CONTROL_TAB_LABELS[item]} />
          ))}
        </TabList>
      )}
      <ContentStack>{tabRegions}</ContentStack>
    </ContentStack>
  );
}
