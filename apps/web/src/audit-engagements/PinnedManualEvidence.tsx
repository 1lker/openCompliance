import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Heading } from "@astryxdesign/core/Heading";
import { Spinner } from "@astryxdesign/core/Spinner";
import { VStack } from "@astryxdesign/core/VStack";
import { useEffect, useImperativeHandle, useRef, useState, type Ref } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import type { ManualEvidence } from "../controls/manualEvidenceTransport";
import { isAuthError, isNotFoundError, pinnedManualEvidenceLabel, sameAccess } from "./helpers";
import ManualEvidenceMetadata from "./ManualEvidenceMetadata";
import { readAuditManualEvidence } from "./transport";
import type { ManualEvidenceSelection, ManualFeedbackTarget, PinnedManualEvidenceSelection } from "./types";

type Inspection = {
  selection: ManualEvidenceSelection;
  target?: ManualFeedbackTarget;
  result: { kind: "loading" } | { kind: "ready"; evidence: ManualEvidence } | { kind: "error"; message: string };
};

function selectionKey(selection: ManualEvidenceSelection) {
  return `${selection.controlId}:${selection.manualEvidenceId}`;
}

export default function PinnedManualEvidence({
  access,
  engagementId,
  inspectorRef,
  selections,
  onAuthFailure,
  onEngagementMissing,
}: {
  access: WorkspaceAccess;
  engagementId: string;
  inspectorRef: Ref<(target: ManualFeedbackTarget) => void>;
  selections: PinnedManualEvidenceSelection[];
  onAuthFailure: (error?: ApiError) => void;
  onEngagementMissing: () => void;
}) {
  const [inspection, setInspection] = useState<Inspection>();
  const request = useRef<AbortController | null>(null);

  useEffect(() => () => request.current?.abort(), []);

  const heading = useRef<HTMLHeadingElement>(null);
  useImperativeHandle(inspectorRef, () => (target) => {
    heading.current?.focus();
    void inspect(target, target);
  });

  async function inspect(selection: ManualEvidenceSelection, target?: ManualFeedbackTarget) {
    if (!selections.some((item) => selectionKey(item) === selectionKey(selection))) {
      request.current?.abort();
      setInspection(undefined);
      onEngagementMissing();
      return;
    }
    request.current?.abort();
    const controller = new AbortController();
    request.current = controller;
    const { signal } = controller;
    setInspection({ selection, target, result: { kind: "loading" } });
    try {
      const response = await readAuditManualEvidence(engagementId, selection, AbortSignal.any([signal, AbortSignal.timeout(10_000)]));
      if (signal.aborted) return;
      if (!sameAccess(response.access, access)) {
        setInspection(undefined);
        onAuthFailure();
        return;
      }
      if (target && (response.evidence.controlRevision !== target.controlRevision || response.evidence.documentDigest !== target.documentDigest)) {
        setInspection({ selection, target, result: { kind: "error", message: "The selected custody record does not match this feedback." } });
        return;
      }
      setInspection({ selection, target, result: { kind: "ready", evidence: response.evidence } });
    } catch (failure) {
      if (signal.aborted) return;
      if (isAuthError(failure)) {
        setInspection(undefined);
        onAuthFailure(failure);
        return;
      }
      const missing = isNotFoundError(failure);
      setInspection({
        selection, target,
        result: { kind: "error", message: missing ? "This pinned manual evidence is unavailable." : "Could not load pinned manual evidence." },
      });
      if (missing) onEngagementMissing();
    }
  }

  const active = inspection && selections.some((selection) => selectionKey(selection) === selectionKey(inspection.selection))
    ? inspection : undefined;

  return (
    <VStack as="section" aria-labelledby="pinned-manual-evidence-heading" gap={3}>
      <Heading level={4} id="pinned-manual-evidence-heading" ref={heading} tabIndex={-1}>Pinned manual evidence</Heading>
      <div className="engagements-selection-list">
        {selections.map((selection) => (
          <Button key={selectionKey(selection)}
            label={`Inspect ${pinnedManualEvidenceLabel(selection)}`}
            variant={active && selectionKey(active.selection) === selectionKey(selection) ? "secondary" : "ghost"}
            className="engagements-selection-button"
            onClick={() => void inspect(selection)} />
        ))}
      </div>
      {active?.result.kind === "loading" && <Spinner label="Loading pinned manual evidence" />}
      {active?.result.kind === "ready" && <ManualEvidenceMetadata evidence={active.result.evidence} canDownload={access.role === "operator"} />}
      {active?.result.kind === "error" && (
        <Banner status="error" role="alert" title={active.result.message}
          endContent={<Button label="Retry manual evidence" variant="secondary" onClick={() => void inspect(active.selection, active.target)} />} />
      )}
    </VStack>
  );
}
