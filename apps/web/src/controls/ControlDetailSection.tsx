import { Button } from "@astryxdesign/core/Button";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { type ReactNode, type RefObject, useCallback, useState } from "react";
import type { WorkspaceAccess } from "../api";
import ControlScopeAssignments from "../program-scope/ControlScopeAssignments";
import ControlEvidence from "./ControlEvidence";
import ControlEvidenceRequests from "./ControlEvidenceRequests";
import { ControlFields } from "./ControlFields";
import ControlFrameworkReferences from "./ControlFrameworkReferences";
import ControlHistory from "./ControlHistory";
import ControlManualEvidence from "./ControlManualEvidence";
import type { Control } from "./transport";

export type StaleControlPins = {
  manual: Set<string>;
  requests: Set<string>;
  framework: Set<string>;
  scope: Set<string>;
  markManual: (pin: string) => void;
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
  const [requests, setRequests] = useState<Set<string>>(() => new Set());
  const [framework, setFramework] = useState<Set<string>>(() => new Set());
  const [scope, setScope] = useState<Set<string>>(() => new Set());

  const markManual = useCallback((pin: string) => setManual((pins) => addPin(pins, pin)), []);
  const markRequests = useCallback((pin: string) => setRequests((pins) => addPin(pins, pin)), []);
  const markFramework = useCallback((pin: string) => setFramework((pins) => addPin(pins, pin)), []);
  const markScope = useCallback((pin: string) => setScope((pins) => addPin(pins, pin)), []);

  return { manual, requests, framework, scope, markManual, markRequests, markFramework, markScope };
}

export default function ControlDetailSection({
  access,
  control,
  headingRef,
  banner,
  editAction,
  stalePins,
  onAccessError,
  onReloadControl,
}: {
  access: WorkspaceAccess;
  control: Control;
  headingRef?: RefObject<HTMLHeadingElement | null>;
  banner?: ReactNode;
  editAction?: ReactNode;
  stalePins: StaleControlPins;
  onAccessError: (failure: unknown) => boolean;
  onReloadControl: (signal: AbortSignal) => Promise<unknown>;
}) {
  const [trackedControlId, setTrackedControlId] = useState(control.id);
  const [showHistory, setShowHistory] = useState(false);
  const [showEvidence, setShowEvidence] = useState(false);
  const [showEvidenceRequests, setShowEvidenceRequests] = useState(false);
  const [showManualEvidence, setShowManualEvidence] = useState(false);
  const [showFrameworkReferences, setShowFrameworkReferences] = useState(false);
  const [showScopeAssignments, setShowScopeAssignments] = useState(false);

  if (trackedControlId !== control.id) {
    setTrackedControlId(control.id);
    setShowHistory(false);
    setShowEvidence(false);
    setShowEvidenceRequests(false);
    setShowManualEvidence(false);
    setShowFrameworkReferences(false);
    setShowScopeAssignments(false);
  }

  const pin = `${control.id}:${control.revision}`;

  return (
    <VStack as="section" aria-labelledby="control-detail-heading" gap={3}>
      <Heading level={2} id="control-detail-heading" tabIndex={-1} ref={headingRef}>{control.title}</Heading>
      <Text as="p" color="secondary">Revision {control.revision}</Text>
      {banner}
      <ControlFields control={control} />
      <HStack gap={2} wrap="wrap">
        {editAction}
        <Button
          label={showHistory ? "Hide revision history" : "View revision history"}
          variant="ghost"
          aria-expanded={showHistory}
          aria-controls={showHistory ? "control-history" : undefined}
          onClick={() => setShowHistory((visible) => !visible)}
        />
        <Button
          label={showEvidence ? "Hide linked evidence" : "View linked evidence"}
          variant="ghost"
          aria-expanded={showEvidence}
          aria-controls={showEvidence ? "control-evidence" : undefined}
          onClick={() => setShowEvidence((visible) => !visible)}
        />
        <Button
          label={showManualEvidence ? "Hide manual evidence" : "View manual evidence"}
          variant="ghost"
          aria-expanded={showManualEvidence}
          aria-controls={showManualEvidence ? "control-manual-evidence" : undefined}
          onClick={() => setShowManualEvidence((visible) => !visible)}
        />
        <Button
          label={showEvidenceRequests ? "Hide evidence requests" : "View evidence requests"}
          variant="ghost"
          aria-expanded={showEvidenceRequests}
          aria-controls={showEvidenceRequests ? "control-evidence-requests" : undefined}
          onClick={() => setShowEvidenceRequests((visible) => !visible)}
        />
        <Button
          label={showFrameworkReferences ? "Hide framework references" : "View framework references"}
          variant="ghost"
          aria-expanded={showFrameworkReferences}
          aria-controls={showFrameworkReferences ? "control-framework-references" : undefined}
          onClick={() => setShowFrameworkReferences((visible) => !visible)}
        />
        <Button
          label={showScopeAssignments ? "Hide scope assignments" : "View scope assignments"}
          variant="ghost"
          aria-expanded={showScopeAssignments}
          aria-controls={showScopeAssignments ? "control-scope-assignments" : undefined}
          onClick={() => setShowScopeAssignments((visible) => !visible)}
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
