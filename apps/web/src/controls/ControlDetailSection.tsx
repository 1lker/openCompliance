import { Heading } from "@astryxdesign/core/Heading";
import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Tab, TabList } from "@astryxdesign/core/TabList";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { type ReactNode, type RefObject, useCallback, useState } from "react";
import type { WorkspaceAccess } from "../api";
import ControlReviews, { type ControlSchedule } from "../control-reviews/ControlReviews";
import ControlEvidenceItems from "../evidence-items/ControlEvidenceItems";
import { MemberPerson } from "../people/useMemberPeople";
import { useNarrowViewport } from "../policies/useNarrowViewport";
import ControlScopeAssignments from "../program-scope/ControlScopeAssignments";
import { DateText } from "../ui/DateText";
import { useRecordTitle } from "../ui/documentTitle";
import { Panel } from "../ui/Panel";
import { Region } from "../ui/Region";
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

function ControlFactsStrip({ control, narrow }: { control: Control; narrow: boolean }) {
  const nextReviewDate = control.reviewDueOn === undefined ? control.nextReviewOn : control.reviewDueOn;
  return (
    <Panel>
      <MetadataList orientation={narrow ? "vertical" : "horizontal"} aria-label="Control facts">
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
      </MetadataList>
    </Panel>
  );
}

function ControlDefinitionDetails({ control }: { control: Control }) {
  const sectionLevel = useControlSectionLevel();
  return (
    <Region title="Definition" level={sectionLevel} headingId="control-definition-heading">
      <Panel layout="rows">
        <VStack gap={4}>
          <VStack gap={1} maxWidth={960}>
            <Text type="label" color="secondary">Objective</Text>
            <WrittenText as="p">{control.objective}</WrittenText>
          </VStack>
          <VStack gap={1} maxWidth={960}>
            <Text type="label" color="secondary">Scope</Text>
            <WrittenText as="p">{control.scope}</WrittenText>
          </VStack>
          {control.applicabilityRationale && (
            <VStack gap={1} maxWidth={960}>
              <Text type="label" color="secondary">Applicability rationale</Text>
              <WrittenText as="p">{control.applicabilityRationale}</WrittenText>
            </VStack>
          )}
        </VStack>
        <MetadataList
          columns="multi"
          orientation="vertical"
          label={{ position: "top" }}
          aria-label="Definition metadata"
        >
          {control.externalCode && (
            <MetadataListItem label="External code">
              <Text as="span" className="oc-machine-text">{control.externalCode}</Text>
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
          <MetadataListItem label="Last revised">
            <DateText value={control.revisedAt} withTime />
          </MetadataListItem>
        </MetadataList>
      </Panel>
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
  banner,
  stalePins,
  onAccessError,
  onReloadControl,
  onControlChange,
}: {
  access: WorkspaceAccess;
  control: Control;
  openedFromRevision?: number;
  activeTab?: ControlTab;
  onTabChange?: (tab: ControlTab) => void;
  headingRef?: RefObject<HTMLHeadingElement | null>;
  /** The control's page names it in its header, so the section draws no title or revision line of its own. */
  titleInPageHeader?: boolean;
  banner?: ReactNode;
  stalePins: StaleControlPins;
  onAccessError: (failure: unknown) => boolean;
  onReloadControl: (signal: AbortSignal) => Promise<Control | undefined>;
  /** Shows a newer state of the control: the schedule a review or interval change gave it, or the revision a review saved. */
  onControlChange: (change: ControlSchedule | Control) => void;
}) {
  useRecordTitle(control.title);
  const narrow = useNarrowViewport();
  const [localTab, setLocalTab] = useState<ControlTab>("evidence");
  const tab = activeTab ?? localTab;
  const selectTab = onTabChange ?? setLocalTab;

  const pin = `${control.id}:${control.revision}`;
  const { markProwler } = stalePins;
  const markProwlerStale = useCallback(() => markProwler(pin), [markProwler, pin]);

  return (
    <VStack as="section" aria-labelledby={titleInPageHeader ? undefined : "control-detail-heading"}
      aria-label={titleInPageHeader ? control.title : undefined} gap={4}>
      {!titleInPageHeader && (
        <>
          <Heading level={2} id="control-detail-heading" tabIndex={-1} ref={headingRef}>{control.title}</Heading>
          <Text as="p" color="secondary">Revision {control.revision}</Text>
        </>
      )}
      {banner}
      <ControlFactsStrip control={control} narrow={narrow} />
      <VStack gap={4}>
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
        {tab === "evidence" && (
          <VStack gap={5}>
            <ControlEvidenceItems key={`evidence-items:${control.id}`} access={access} controlId={control.id}
              canChange={changesControl(access, control)} onAccessError={onAccessError} />
            {control.evidenceCadence === "periodic_manual" && (
              <ControlEvidencePeriods key={`periods:${pin}`} access={access} control={control} onAccessError={onAccessError} />
            )}
            <ControlEvidence
              key={pin}
              access={access}
              control={control}
              historicControlRevision={openedFromRevision}
              onAccessError={onAccessError}
              onReloadControl={onReloadControl}
            />
            <ControlEvidenceRequests
              key={`requests:${pin}`}
              access={access}
              control={control}
              needsReload={stalePins.requests.has(pin)}
              onAccessError={onAccessError}
              onReloadControl={onReloadControl}
              onStaleControl={() => stalePins.markRequests(pin)}
            />
            <ControlManualEvidence
              key={`manual:${pin}`}
              access={access}
              control={control}
              needsReload={stalePins.manual.has(pin)}
              onAccessError={onAccessError}
              onReloadControl={onReloadControl}
              onStaleControl={() => stalePins.markManual(pin)}
            />
            <ControlDocumentPins key={`documents:${pin}`} access={access} control={control} onAccessError={onAccessError} />
            <ControlProwlerEvidence
              key={`prowler:${pin}`}
              access={access}
              control={control}
              needsReload={stalePins.prowler.has(pin)}
              onAccessError={onAccessError}
              onReloadControl={onReloadControl}
              onStaleControl={markProwlerStale}
            />
          </VStack>
        )}
        {tab === "details" && (
          <VStack gap={5}>
            <ControlDefinitionDetails control={control} />
            {control.automatedRule && (
              <ControlAutomatedRule key={control.automatedRule} access={access} rule={control.automatedRule} onAccessError={onAccessError} />
            )}
            <ControlReviews key={`reviews:${control.id}`} access={access} control={control}
              canChange={changesControl(access, control)} onAccessError={onAccessError}
              onReloadControl={onReloadControl} onControlChange={onControlChange} />
          </VStack>
        )}
        {tab === "mappings" && (
          <VStack gap={5}>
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
          </VStack>
        )}
        {tab === "history" && (
          <VStack gap={5}>
            <ControlHistory
              key={pin}
              access={access}
              controlId={control.id}
              onAccessError={onAccessError}
            />
          </VStack>
        )}
        {tab === "activity" && (
          <VStack gap={5}>
            <ControlActivity
              key={`activity:${control.id}`}
              access={access}
              controlId={control.id}
              onAccessError={onAccessError}
            />
          </VStack>
        )}
      </VStack>
    </VStack>
  );
}
