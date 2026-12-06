import { Button } from "@astryxdesign/core/Button";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { type Dispatch, type ReactNode, type RefObject, type SetStateAction, useCallback, useState } from "react";
import type { WorkspaceAccess } from "../api";
import ControlReviews, { type ControlSchedule } from "../control-reviews/ControlReviews";
import ControlEvidenceItems from "../evidence-items/ControlEvidenceItems";
import ControlScopeAssignments from "../program-scope/ControlScopeAssignments";
import { changesControl } from "../workspace-session/capabilities";
import ControlDocumentPins from "./ControlDocumentPins";
import ControlEvidence from "./ControlEvidence";
import ControlEvidencePeriods from "./ControlEvidencePeriods";
import ControlEvidenceRequests from "./ControlEvidenceRequests";
import ControlAutomatedRule from "./ControlAutomatedRule";
import { ControlFields } from "./ControlFields";
import ControlFrameworkReferences from "./ControlFrameworkReferences";
import ControlHistory from "./ControlHistory";
import ControlManualEvidence from "./ControlManualEvidence";
import ControlPolicies from "./ControlPolicies";
import ControlProwlerEvidence from "./ControlProwlerEvidence";
import type { Control } from "./transport";
import { useRecordTitle } from "../ui/documentTitle";

export type ControlDetailPanel = "history" | "linked" | "requests" | "manual" | "prowler" | "framework" | "scope";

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
  titleInPageHeader = false,
  banner,
  editAction,
  panels,
  setPanels,
  stalePins,
  onAccessError,
  onReloadControl,
  onControlChange,
}: {
  access: WorkspaceAccess;
  control: Control;
  openedFromRevision?: number;
  headingRef?: RefObject<HTMLHeadingElement | null>;
  /** The control's page names it in its header, so the section draws no title or revision line of its own. */
  titleInPageHeader?: boolean;
  banner?: ReactNode;
  editAction?: ReactNode;
  panels: ReadonlySet<ControlDetailPanel>;
  setPanels: Dispatch<SetStateAction<ReadonlySet<ControlDetailPanel>>>;
  stalePins: StaleControlPins;
  onAccessError: (failure: unknown) => boolean;
  onReloadControl: (signal: AbortSignal) => Promise<Control | undefined>;
  /** Shows a newer state of the control: the schedule a review or interval change gave it, or the revision a review saved. */
  onControlChange: (change: ControlSchedule | Control) => void;
}) {
  useRecordTitle(control.title);
  const showHistory = panels.has("history");
  const showEvidence = panels.has("linked");
  const showEvidenceRequests = panels.has("requests");
  const showManualEvidence = panels.has("manual");
  const showProwlerEvidence = panels.has("prowler");
  const showFrameworkReferences = panels.has("framework");
  const showScopeAssignments = panels.has("scope");

  function togglePanel(panel: ControlDetailPanel) {
    setPanels((previous) => {
      const next = new Set(previous);
      if (next.has(panel)) next.delete(panel);
      else next.add(panel);
      return next;
    });
  }

  const pin = `${control.id}:${control.revision}`;
  const { markProwler } = stalePins;
  const markProwlerStale = useCallback(() => markProwler(pin), [markProwler, pin]);

  return (
    <VStack as="section" aria-labelledby={titleInPageHeader ? undefined : "control-detail-heading"}
      aria-label={titleInPageHeader ? control.title : undefined} gap={3}>
      {!titleInPageHeader && (
        <>
          <Heading level={2} id="control-detail-heading" tabIndex={-1} ref={headingRef}>{control.title}</Heading>
          <Text as="p" color="secondary">Revision {control.revision}</Text>
        </>
      )}
      {banner}
      <ControlFields control={control} />
      {control.automatedRule && (
        <ControlAutomatedRule key={control.automatedRule} access={access} rule={control.automatedRule} onAccessError={onAccessError} />
      )}
      {control.evidenceCadence === "periodic_manual" && (
        <ControlEvidencePeriods key={`periods:${pin}`} access={access} control={control} onAccessError={onAccessError} />
      )}
      <ControlPolicies key={`policies:${control.id}`} access={access} controlId={control.id} onAccessError={onAccessError} />
      <ControlReviews key={`reviews:${control.id}`} access={access} control={control}
        canChange={changesControl(access, control)} onAccessError={onAccessError}
        onReloadControl={onReloadControl} onControlChange={onControlChange} />
      <ControlEvidenceItems key={`evidence-items:${control.id}`} access={access} controlId={control.id}
        canChange={changesControl(access, control)} onAccessError={onAccessError} />
      <HStack gap={2} wrap="wrap">
        {editAction}
        <Button
          label={showHistory ? "Hide revision history" : "View revision history"}
          variant="ghost"
          aria-expanded={showHistory}
          aria-controls={showHistory ? "control-history" : undefined}
          onClick={() => togglePanel("history")}
        />
        <Button
          label={showEvidence ? "Hide linked evidence" : "View linked evidence"}
          variant="ghost"
          aria-expanded={showEvidence}
          aria-controls={showEvidence ? "control-evidence" : undefined}
          onClick={() => togglePanel("linked")}
        />
        <Button
          label={showManualEvidence ? "Hide manual evidence" : "View manual evidence"}
          variant="ghost"
          aria-expanded={showManualEvidence}
          aria-controls={showManualEvidence ? "control-manual-evidence" : undefined}
          onClick={() => togglePanel("manual")}
        />
        <Button
          label={showProwlerEvidence ? "Hide Prowler scanner results" : "View Prowler scanner results"}
          variant="ghost"
          aria-expanded={showProwlerEvidence}
          aria-controls={showProwlerEvidence ? "control-prowler-evidence" : undefined}
          onClick={() => togglePanel("prowler")}
        />
        <Button
          label={showEvidenceRequests ? "Hide evidence requests" : "View evidence requests"}
          variant="ghost"
          aria-expanded={showEvidenceRequests}
          aria-controls={showEvidenceRequests ? "control-evidence-requests" : undefined}
          onClick={() => togglePanel("requests")}
        />
        <Button
          label={showFrameworkReferences ? "Hide framework references" : "View framework references"}
          variant="ghost"
          aria-expanded={showFrameworkReferences}
          aria-controls={showFrameworkReferences ? "control-framework-references" : undefined}
          onClick={() => togglePanel("framework")}
        />
        <Button
          label={showScopeAssignments ? "Hide scope assignments" : "View scope assignments"}
          variant="ghost"
          aria-expanded={showScopeAssignments}
          aria-controls={showScopeAssignments ? "control-scope-assignments" : undefined}
          onClick={() => togglePanel("scope")}
        />
      </HStack>
      {showHistory && (
        <ControlHistory
          key={pin}
          access={access}
          controlId={control.id}
          onAccessError={onAccessError}
        />
      )}
      {showEvidence && (
        <ControlEvidence
          key={pin}
          access={access}
          control={control}
          historicControlRevision={openedFromRevision}
          onAccessError={onAccessError}
          onReloadControl={onReloadControl}
        />
      )}
      {showManualEvidence && (
        <ControlManualEvidence
          key={`manual:${pin}`}
          access={access}
          control={control}
          needsReload={stalePins.manual.has(pin)}
          onAccessError={onAccessError}
          onReloadControl={onReloadControl}
          onStaleControl={() => stalePins.markManual(pin)}
        />
      )}
      {showManualEvidence && (
        <ControlDocumentPins key={`documents:${pin}`} access={access} control={control} onAccessError={onAccessError} />
      )}
      {showProwlerEvidence && (
        <ControlProwlerEvidence
          key={`prowler:${pin}`}
          access={access}
          control={control}
          needsReload={stalePins.prowler.has(pin)}
          onAccessError={onAccessError}
          onReloadControl={onReloadControl}
          onStaleControl={markProwlerStale}
        />
      )}
      {showEvidenceRequests && (
        <ControlEvidenceRequests
          key={`requests:${pin}`}
          access={access}
          control={control}
          needsReload={stalePins.requests.has(pin)}
          onAccessError={onAccessError}
          onReloadControl={onReloadControl}
          onStaleControl={() => stalePins.markRequests(pin)}
        />
      )}
      {showFrameworkReferences && (
        <ControlFrameworkReferences
          key={`framework:${pin}`}
          access={access}
          control={control}
          needsReload={stalePins.framework.has(pin)}
          onAccessError={onAccessError}
          onReloadControl={onReloadControl}
          onStaleControl={() => stalePins.markFramework(pin)}
        />
      )}
      {showScopeAssignments && (
        <ControlScopeAssignments
          key={`scope:${pin}`}
          access={access}
          control={control}
          needsReload={stalePins.scope.has(pin)}
          onAccessError={onAccessError}
          onReloadControl={onReloadControl}
          onStaleControl={() => stalePins.markScope(pin)}
        />
      )}
    </VStack>
  );
}
