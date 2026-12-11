import { Button } from "@astryxdesign/core/Button";
import { ListItem } from "@astryxdesign/core/List";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { listProwlerScanImports } from "../controls/prowlerEvidenceTransport";
import { sameMemberScope } from "../shared/access";
import { ApiError, isAuthError } from "../shared/apiError";
import { withRequestTimeout } from "../shared/timeouts";
import { BreakAtSeparators } from "../ui/BreakAtSeparators";
import { ContentStack, InlineRow, PageFailure, Rows, TightStack } from "../ui/layout";
import { Region } from "../ui/Region";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { CheckResultBadge } from "../ui/status/CheckResultBadge";
import { DispositionText } from "../ui/status/DispositionText";
import { StatusMark } from "../ui/status/StatusMark";
import { WrittenText } from "../ui/WrittenText";
import { lacksViewCapability } from "../workspace-session/capabilities";
import {
  parsePinnedCheckEvidence,
  prowlerFeedbackSelectionKey,
  selectionKey,
  selectionMatches,
  type TargetDispositionSummary,
} from "./helpers";
import ProwlerEvidenceMetadata, {
  parsePinnedProwlerCheck,
  PinnedProwlerCheckMetadata,
} from "./ProwlerEvidenceMetadata";
import type { FeedbackDrawerKind } from "./ReviewerFeedbackForms";
import { readAuditCheckRevision } from "./transport";
import type {
  AuditCheckEvidence,
  AuditSelection,
  DispositionSelection,
  PinnedSelection,
  SelectedProwlerEvidence,
} from "./types";

type PinnedCheckSelection = Extract<PinnedSelection, { kind: "check" }>;

type PinnedCheckEntryState =
  | { kind: "loading" }
  | { kind: "error"; message: string }
  | { kind: "ready"; checkEvidence: AuditCheckEvidence };

/**
 * Renders pinned Prowler evidence for an engagement: both frozen full-scan Prowler check revisions
 * (`prowler-*` selections) and legacy frozen single-check projections (`prowlerEvidence`).
 * Reviewers read strictly through the engagement's own frozen revision endpoint with zero
 * operator catalog calls.
 */
export default function PinnedProwlerEvidence({
  items,
  prowlerChecks = [],
  access,
  engagementId,
  activeSelection,
  dispositions,
  onInspectCheck,
  onOpenFeedback,
  onAuthFailure,
  headingLevel = 3,
}: {
  items: readonly SelectedProwlerEvidence[];
  prowlerChecks?: readonly PinnedCheckSelection[];
  access?: WorkspaceAccess;
  engagementId?: string;
  activeSelection?: AuditSelection;
  dispositions?: ReadonlyMap<string, TargetDispositionSummary>;
  onInspectCheck?: (selection: AuditSelection) => void;
  onOpenFeedback?: (
    target: DispositionSelection,
    label: string,
    mode: Exclude<FeedbackDrawerKind, null>,
  ) => void;
  onAuthFailure?: (error?: ApiError) => void;
  headingLevel?: 2 | 3;
}) {
  const [entries, setEntries] = useState<Record<string, PinnedCheckEntryState>>({});
  const [scanIdByDigest, setScanIdByDigest] = useState<Record<string, string>>({});
  const onAuthFailureRef = useRef(onAuthFailure);
  onAuthFailureRef.current = onAuthFailure;

  const checksSignature = useMemo(
    () => prowlerChecks.map((item) => `${item.checkId}:${item.evidenceRevisionDigest}`).join("|"),
    [prowlerChecks],
  );

  const loadOneCheck = useCallback(
    async (selection: PinnedCheckSelection, signal: AbortSignal) => {
      if (!engagementId) return;
      const key = selectionKey(selection);
      setEntries((prev) => ({ ...prev, [key]: { kind: "loading" } }));
      try {
        const loaded = await readAuditCheckRevision(
          engagementId,
          selection.checkId,
          selection.evidenceRevisionDigest,
          withRequestTimeout(signal),
        );
        if (signal.aborted) return;
        if (access && !sameMemberScope(loaded.access, access)) {
          onAuthFailureRef.current?.();
          return;
        }
        setEntries((prev) => ({ ...prev, [key]: { kind: "ready", checkEvidence: loaded } }));
      } catch (failure) {
        if (signal.aborted) return;
        if (isAuthError(failure)) {
          onAuthFailureRef.current?.(failure);
          return;
        }
        const message =
          failure instanceof ApiError && failure.status === 404
            ? "This pinned Prowler check revision is no longer available."
            : failure instanceof ApiError && failure.status === 409
              ? "This pinned Prowler check revision could not be loaded due to a conflict."
              : "Could not load pinned Prowler finding details.";
        setEntries((prev) => ({ ...prev, [key]: { kind: "error", message } }));
      }
    },
    [access, engagementId],
  );

  const retryControllers = useRef<Map<string, AbortController>>(new Map());

  useEffect(() => {
    const controllers = retryControllers.current;
    if (!engagementId || prowlerChecks.length === 0) {
      setEntries({});
      setScanIdByDigest({});
      return;
    }

    const controller = new AbortController();
    setEntries({});
    for (const selection of prowlerChecks) {
      void loadOneCheck(selection, controller.signal);
    }

    const canResolveScans =
      access !== undefined
      && access.role === "operator"
      && access.workspaceId !== "demo"
      && !lacksViewCapability(access, "prowler-scans");

    if (canResolveScans) {
      void listProwlerScanImports(access, null, withRequestTimeout(controller.signal)).then(
        (page) => {
          if (controller.signal.aborted) return;
          const map: Record<string, string> = {};
          for (const scan of page.imports) {
            if (!map[scan.sourceDigest]) {
              map[scan.sourceDigest] = scan.id;
            }
          }
          setScanIdByDigest(map);
        },
        (failure) => {
          if (controller.signal.aborted) return;
          if (failure instanceof ApiError && failure.status === 401) {
            onAuthFailureRef.current?.(failure);
          }
        },
      );
    } else {
      setScanIdByDigest({});
    }

    return () => {
      controller.abort();
      for (const retry of controllers.values()) retry.abort();
      controllers.clear();
    };
  }, [access, checksSignature, engagementId, loadOneCheck, prowlerChecks]);

  function retryCheck(selection: PinnedCheckSelection) {
    const key = selectionKey(selection);
    retryControllers.current.get(key)?.abort();
    const controller = new AbortController();
    retryControllers.current.set(key, controller);
    void loadOneCheck(selection, controller.signal);
  }

  const totalCount = items.length + prowlerChecks.length;
  if (totalCount === 0) return null;

  return (
    <Region
      title={`Pinned Prowler scanner results (${totalCount})`}
      mark={{ kind: "scanner", id: "prowler" }}
      headingId="pinned-prowler-evidence-heading"
      level={headingLevel}
      description="Frozen scanner projections captured when this engagement was created. Scanner reported verdicts, collection coverage, and freshness at import remain separate from control readiness and reviewer disposition."
    >
      <ContentStack>
        {prowlerChecks.length > 0 && (
          <Rows aria-label="Pinned Prowler scan findings">
            {prowlerChecks.map((selection) => {
              const key = selectionKey(selection);
              const state = entries[key] ?? { kind: "loading" as const };
              const isSelected = activeSelection ? selectionMatches(activeSelection, selection) : false;
              const parsedCheck =
                state.kind === "ready" ? parsePinnedCheckEvidence(state.checkEvidence.evidence) : null;
              const prowlerParsed = parsedCheck ? parsePinnedProwlerCheck(parsedCheck) : null;
              const exceptionActive =
                state.kind === "ready"
                && (state.checkEvidence.exception?.state === "approved"
                  || state.checkEvidence.coveredBy?.state === "approved");
              const resolvedScanId =
                access?.role === "operator" && prowlerParsed?.sourceDigest
                  ? scanIdByDigest[prowlerParsed.sourceDigest]
                  : undefined;

              return (
                <ListItem
                  key={key}
                  align="start"
                  label={(
                    <InlineRow>
                      <WrittenText>{selection.title}</WrittenText>
                      {prowlerParsed && <CheckResultBadge result={prowlerParsed.status} />}
                      {exceptionActive && <StatusMark form="plain" label="Excepted" />}
                    </InlineRow>
                  )}
                  description={
                    state.kind === "loading" ? (
                      <RegionSkeleton label={`Loading pinned Prowler finding ${selection.title}`} rows={1} />
                    ) : state.kind === "error" ? (
                      <PageFailure
                        kind="load"
                        title={state.message}
                        onRetry={() => retryCheck(selection)}
                      />
                    ) : parsedCheck ? (
                      <PinnedProwlerCheckMetadata
                        check={parsedCheck}
                        scanId={resolvedScanId}
                      />
                    ) : (
                      <PageFailure
                        kind="load"
                        title="Could not decode pinned Prowler finding details."
                      />
                    )
                  }
                  endContent={onInspectCheck ? (
                    <Button
                      type="button"
                      label="Inspect"
                      variant="ghost"
                      aria-current={isSelected ? "true" : undefined}
                      onClick={() =>
                        onInspectCheck({
                          kind: "check",
                          checkId: selection.checkId,
                          evidenceRevisionDigest: selection.evidenceRevisionDigest,
                        })
                      }
                    />
                  ) : undefined}
                />
              );
            })}
          </Rows>
        )}

        {items.length > 0 && (
          <Rows aria-label="Pinned Prowler scanner results">
            {items.map(({ controlId, evidence }) => {
              const target: DispositionSelection = {
                kind: "prowler_evidence",
                controlId,
                prowlerEvidenceId: evidence.id,
                controlRevision: evidence.controlRevision,
              };
              const disposition = dispositions?.get(prowlerFeedbackSelectionKey(target));
              const label = `Prowler · ${evidence.checkId}`;
              return (
                <ListItem
                  key={`${controlId}:${evidence.id}`}
                  align="start"
                  label={
                    <WrittenText>
                      Prowler {evidence.scannerVersion} · <BreakAtSeparators value={evidence.checkId} />
                    </WrittenText>
                  }
                  description={(
                    <TightStack>
                      <ProwlerEvidenceMetadata controlId={controlId} evidence={evidence} />
                      {disposition && (
                        <DispositionText
                          disposition={disposition.disposition}
                          reviewer={disposition.reviewerName}
                        />
                      )}
                    </TightStack>
                  )}
                  endContent={onOpenFeedback ? (
                    <MoreMenu
                      label={`Review actions for ${label}`}
                      alignment="end"
                      items={[
                        { label: "Record disposition", onClick: () => onOpenFeedback(target, label, "disposition") },
                        { label: "Open follow-up", onClick: () => onOpenFeedback(target, label, "follow_up") },
                      ]}
                    />
                  ) : undefined}
                />
              );
            })}
          </Rows>
        )}
      </ContentStack>
    </Region>
  );
}
