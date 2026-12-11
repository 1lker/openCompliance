import { Button } from "@astryxdesign/core/Button";
import { ListItem } from "@astryxdesign/core/List";
import { Text } from "@astryxdesign/core/Text";
import { useEffect, useImperativeHandle, useRef, useState, type Ref } from "react";
import type { WorkspaceAccess } from "../api";
import type { ManualEvidence } from "../controls/manualEvidenceTransport";
import { sameMemberScope } from "../shared/access";
import { isAuthError, isNotFoundError, type ApiError } from "../shared/apiError";
import { withRequestTimeout } from "../shared/timeouts";
import { Actions, ContentStack, PageFailure, Rows } from "../ui/layout";
import { Region } from "../ui/Region";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { DispositionText } from "../ui/status/DispositionText";
import { manualSelectionKey, pinnedManualEvidenceLabel, type TargetDispositionSummary } from "./helpers";
import ManualEvidenceMetadata from "./ManualEvidenceMetadata";
import type { FeedbackDrawerKind } from "./ReviewerFeedbackForms";
import { readAuditManualEvidence } from "./transport";
import type {
  DispositionSelection,
  ManualEvidenceSelection,
  ManualFeedbackTarget,
  PinnedManualEvidenceSelection,
} from "./types";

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
  dispositions,
  headingLevel = 3,
  onOpenFeedback,
  onAuthFailure,
  onEngagementMissing,
}: {
  access: WorkspaceAccess;
  engagementId: string;
  inspectorRef: Ref<(target: ManualFeedbackTarget) => void>;
  selections: PinnedManualEvidenceSelection[];
  dispositions?: ReadonlyMap<string, TargetDispositionSummary>;
  headingLevel?: 2 | 3;
  onOpenFeedback?: (
    target: DispositionSelection,
    label: string,
    mode: Exclude<FeedbackDrawerKind, null>,
  ) => void;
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
  const ready = active?.result.kind === "ready"
    ? { selection: active.selection, evidence: active.result.evidence }
    : undefined;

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
            const disposition = dispositions?.get(manualSelectionKey(selection));
            return (
              <ListItem
                key={key}
                label={<Text>{label}</Text>}
                description={disposition ? (
                  <DispositionText
                    disposition={disposition.disposition}
                    reviewer={disposition.reviewerName}
                  />
                ) : undefined}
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
        {active?.result.kind === "loading" && <RegionSkeleton label="Loading pinned manual evidence" rows={2} />}
        {ready && (
          <ContentStack>
            <ManualEvidenceMetadata evidence={ready.evidence} canDownload={access.role === "operator"} />
            {onOpenFeedback && (
              <Region
                title="Reviewer feedback"
                headingId="pinned-manual-feedback-heading"
                level={headingLevel}
                actions={(
                  <Actions stretchBelow="narrow">
                    <Button
                      label="Record disposition"
                      variant="secondary"
                      onClick={() => {
                        const matched = selections.find((item) => selectionKey(item) === selectionKey(ready.selection));
                        const target: DispositionSelection = {
                          kind: "manual_evidence",
                          controlId: ready.selection.controlId,
                          manualEvidenceId: ready.selection.manualEvidenceId,
                          controlRevision: ready.evidence.controlRevision,
                          documentDigest: ready.evidence.documentDigest,
                        };
                        onOpenFeedback(target, matched ? pinnedManualEvidenceLabel(matched) : ready.evidence.title, "disposition");
                      }}
                    />
                    <Button
                      label="Open follow-up"
                      variant="secondary"
                      onClick={() => {
                        const matched = selections.find((item) => selectionKey(item) === selectionKey(ready.selection));
                        const target: DispositionSelection = {
                          kind: "manual_evidence",
                          controlId: ready.selection.controlId,
                          manualEvidenceId: ready.selection.manualEvidenceId,
                          controlRevision: ready.evidence.controlRevision,
                          documentDigest: ready.evidence.documentDigest,
                        };
                        onOpenFeedback(target, matched ? pinnedManualEvidenceLabel(matched) : ready.evidence.title, "follow_up");
                      }}
                    />
                  </Actions>
                )}
              />
            )}
          </ContentStack>
        )}
        {active?.result.kind === "error" && (
          <PageFailure
            kind="load"
            title={active.result.message}
            onRetry={() => void inspect(active.selection, active.target)}
          />
        )}
      </ContentStack>
    </Region>
  );
}
