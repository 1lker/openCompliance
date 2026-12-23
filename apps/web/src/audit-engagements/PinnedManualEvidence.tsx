import { useTranslation } from "react-i18next";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { Text } from "@astryxdesign/core/Text";
import { useEffect, useImperativeHandle, useRef, useState, type Ref } from "react";
import type { WorkspaceAccess } from "../api";
import type { ManualEvidence } from "../controls/manualEvidenceTransport";
import { sameMemberScope } from "../shared/access";
import { isAuthError, isNotFoundError, type ApiError } from "../shared/apiError";
import { withRequestTimeout } from "../shared/timeouts";
import { ContentStack, ListRow, PageFailure, Rows } from "../ui/layout";
import { Region } from "../ui/Region";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { DispositionText } from "../ui/status/DispositionText";
import { reachesSection } from "../workspace-session/capabilities";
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
import { PinnedPages } from "./PinnedPages";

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
  const { t: auditT } = useTranslation("audit-engagements");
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
      if (
        target
        && (
          response.evidence.controlRevision !== target.controlRevision
          || (response.evidence.documentDigest ?? null) !== (target.documentDigest ?? null)
        )
      ) {
        setInspection({ selection, target, result: { kind: "error", message: auditT("theSelectedCustodyRecordDoesNotMatchThisFeedback") } });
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
        result: { kind: "error", message: missing ? auditT("thisPinnedManualEvidenceIsUnavailable") : auditT("couldNotLoadPinnedManualEvidence") },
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
      title={auditT("pinnedManualEvidence")}
      headingId="pinned-manual-evidence-heading"
      level={headingLevel}
      isFocusTarget
    >
      <ContentStack>
        <PinnedPages items={selections} label={auditT("pinnedManualEvidenceItems")} activeIndex={active ? selections.findIndex((selection) => selectionKey(selection) === selectionKey(active.selection)) : -1}>
          {(shown) => (
            <Rows aria-label={auditT("pinnedManualEvidenceItems")}>
              {shown.map((selection) => {
                const key = selectionKey(selection);
                const label = pinnedManualEvidenceLabel(selection);
                const selected = Boolean(active && selectionKey(active.selection) === key);
                const disposition = dispositions?.get(manualSelectionKey(selection));
                return (
                  <ListRow
                    key={key}
                    title={<Text>{label}</Text>}
                    status={disposition ? (
                      <DispositionText
                        disposition={disposition.disposition}
                        reviewer={disposition.reviewerName}
                      />
                    ) : undefined}
                    onActivate={() => void inspect(selection)}
                    activateLabel={auditT("inspectLabel", { label })}
                    isCurrent={selected}
                    menu={selected && ready && onOpenFeedback ? (
                      <MoreMenu
                        label={auditT("reviewActionsForLabel", { label })}
                        alignment="end"
                        items={[
                          {
                            label: auditT("recordDisposition"),
                            onClick: () => {
                              const target: DispositionSelection = {
                                kind: "manual_evidence",
                                controlId: ready.selection.controlId,
                                manualEvidenceId: ready.selection.manualEvidenceId,
                                controlRevision: ready.evidence.controlRevision,
                                documentDigest: ready.evidence.documentDigest,
                              };
                              onOpenFeedback(target, label, "disposition");
                            },
                          },
                          {
                            label: auditT("openFollowUp"),
                            onClick: () => {
                              const target: DispositionSelection = {
                                kind: "manual_evidence",
                                controlId: ready.selection.controlId,
                                manualEvidenceId: ready.selection.manualEvidenceId,
                                controlRevision: ready.evidence.controlRevision,
                                documentDigest: ready.evidence.documentDigest,
                              };
                              onOpenFeedback(target, label, "follow_up");
                            },
                          },
                        ]}
                      />
                    ) : undefined}
                  />
                );
              })}
            </Rows>
          )}
        </PinnedPages>
        {active?.result.kind === "loading" && <RegionSkeleton label={auditT("loadingPinnedManualEvidence")} rows={2} />}
        {ready && <ManualEvidenceMetadata evidence={ready.evidence} canDownload={reachesSection(access, "evidenceDocuments")} />}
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
