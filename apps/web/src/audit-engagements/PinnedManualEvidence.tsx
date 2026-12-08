import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { ListItem } from "@astryxdesign/core/List";
import { Spinner } from "@astryxdesign/core/Spinner";
import { Text } from "@astryxdesign/core/Text";
import { useEffect, useImperativeHandle, useRef, useState, type Ref } from "react";
import type { WorkspaceAccess } from "../api";
import type { ManualEvidence } from "../controls/manualEvidenceTransport";
import { sameMemberScope } from "../shared/access";
import { isAuthError, isNotFoundError, type ApiError } from "../shared/apiError";
import { withRequestTimeout } from "../shared/timeouts";
import { ContentStack, Rows } from "../ui/layout";
import { Region } from "../ui/Region";
import { pinnedManualEvidenceLabel } from "./helpers";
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
  headingLevel = 3,
  onAuthFailure,
  onEngagementMissing,
}: {
  access: WorkspaceAccess;
  engagementId: string;
  inspectorRef: Ref<(target: ManualFeedbackTarget) => void>;
  selections: PinnedManualEvidenceSelection[];
  headingLevel?: 2 | 3;
  onAuthFailure: (error?: ApiError) => void;
  onEngagementMissing: () => void;
}) {
  const [inspection, setInspection] = useState<Inspection>();
  const request = useRef<AbortController | null>(null);

  useEffect(() => () => request.current?.abort(), []);

  useImperativeHandle(inspectorRef, () => (target) => {
    document.getElementById("pinned-manual-evidence-heading")?.focus();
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
      const response = await readAuditManualEvidence(engagementId, selection, withRequestTimeout(signal));
      if (signal.aborted) return;
      if (!sameMemberScope(response.access, access)) {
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
    <Region
      title="Pinned manual evidence"
      headingId="pinned-manual-evidence-heading"
      level={headingLevel}
      isFocusTarget
    >
      <ContentStack>
        <Rows aria-label="Pinned manual evidence items">
          {selections.map((selection) => {
            const key = selectionKey(selection);
            const label = pinnedManualEvidenceLabel(selection);
            const selected = Boolean(active && selectionKey(active.selection) === key);
            return (
              <ListItem
                key={key}
                label={<Text>{label}</Text>}
                endContent={
                  <Button
                    label={`Inspect ${label}`}
                    variant="ghost"
                    aria-current={selected ? "true" : undefined}
                    onClick={() => void inspect(selection)}
                  >
                    Inspect
                  </Button>
                }
              />
            );
          })}
        </Rows>
        {active?.result.kind === "loading" && <Spinner label="Loading pinned manual evidence" />}
        {active?.result.kind === "ready" && <ManualEvidenceMetadata evidence={active.result.evidence} canDownload={access.role === "operator"} />}
        {active?.result.kind === "error" && (
          <Banner
            status="error"
            role="alert"
            title={active.result.message}
            endContent={<Button label="Retry" variant="secondary" onClick={() => void inspect(active.selection, active.target)} />}
          />
        )}
      </ContentStack>
    </Region>
  );
}
