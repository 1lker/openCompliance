import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { Tab, TabList } from "@astryxdesign/core/TabList";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { type ReactNode, type RefObject, useCallback, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { CheckTimestamp } from "../WorkspaceOverview";
import MemberName from "../identifiers/MemberName";
import ControlScopeAssignments from "../program-scope/ControlScopeAssignments";
import ControlEvidence from "./ControlEvidence";
import ControlEvidenceRequests from "./ControlEvidenceRequests";
import ControlFrameworkReferences from "./ControlFrameworkReferences";
import ControlHistory from "./ControlHistory";
import ControlManualEvidence from "./ControlManualEvidence";
import ControlProwlerEvidence from "./ControlProwlerEvidence";
import ControlSummary from "./ControlSummary";
import type { Control } from "./transport";
import { useControlSummary } from "./useControlSummary";

export const controlDetailTabs = ["evidence", "mappings", "history"] as const;
export type ControlDetailTab = (typeof controlDetailTabs)[number];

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

export default function ControlDetailSection({
  access,
  control,
  openedFromRevision,
  headingRef,
  headingLevel = 2,
  banner,
  backAction,
  editAction,
  tab,
  setTab,
  stalePins,
  onAccessError,
  onReloadControl,
}: {
  access: WorkspaceAccess;
  control: Control;
  openedFromRevision?: number;
  headingRef?: RefObject<HTMLHeadingElement | null>;
  headingLevel?: 1 | 2;
  banner?: ReactNode;
  backAction?: ReactNode;
  editAction?: ReactNode;
  tab: ControlDetailTab;
  setTab: (tab: ControlDetailTab) => void;
  stalePins: StaleControlPins;
  onAccessError: (failure: unknown) => boolean;
  onReloadControl: (signal: AbortSignal) => Promise<unknown>;
}) {
  const pin = `${control.id}:${control.revision}`;
  const { markProwler } = stalePins;
  const markProwlerStale = useCallback(() => markProwler(pin), [markProwler, pin]);
  const summary = useControlSummary(access, control, onAccessError);
  const panelId = `control-detail-${tab}`;

  return (
    <VStack as="section" aria-labelledby="control-detail-heading" gap={4} className="controls-detail">
      {backAction}
      <VStack gap={2}>
        <HStack gap={3} wrap="wrap" justify="between" vAlign="start" className="controls-detail-title">
          <VStack gap={1} className="controls-detail-heading">
            <Heading level={headingLevel} id="control-detail-heading" tabIndex={-1} ref={headingRef}>{control.title}</Heading>
            <Text as="p" type="supporting" color="secondary">
              <span>Revision {control.revision}</span> · Recorded by <MemberName memberId={control.revisedByMemberId} /> · <CheckTimestamp value={control.revisedAt} compact />
            </Text>
          </VStack>
          {editAction}
        </HStack>
        <Text as="p" color="secondary" style={{ whiteSpace: "pre-wrap" }}>{control.objective}</Text>
      </VStack>
      {banner}
      <ControlSummary control={control} summary={summary} />
      <TabList value={tab} onChange={(value) => setTab(value as ControlDetailTab)} role="tablist" hasDivider>
        <Tab value="evidence" label="Evidence" panelId="control-detail-evidence" />
        <Tab value="mappings" label="Mappings" panelId="control-detail-mappings" />
        <Tab value="history" label="History" panelId="control-detail-history" />
      </TabList>
      <VStack id={panelId} role="tabpanel" aria-label={tab === "evidence" ? "Evidence" : tab === "mappings" ? "Mappings" : "History"} gap={6}>
        {tab === "evidence" && (
          <>
            <ControlEvidence
              key={pin}
              access={access}
              control={control}
              historicControlRevision={openedFromRevision}
              onAccessError={onAccessError}
              onReloadControl={onReloadControl}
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
            <ControlProwlerEvidence
              key={`prowler:${pin}`}
              access={access}
              control={control}
              needsReload={stalePins.prowler.has(pin)}
              onAccessError={onAccessError}
              onReloadControl={onReloadControl}
              onStaleControl={markProwlerStale}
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
      </VStack>
    </VStack>
  );
}
