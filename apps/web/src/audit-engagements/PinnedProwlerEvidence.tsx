import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { ListItem } from "@astryxdesign/core/List";
import { Spinner } from "@astryxdesign/core/Spinner";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { listProwlerScanImports } from "../controls/prowlerEvidenceTransport";
import { sameMemberScope } from "../shared/access";
import { ApiError, isAuthError } from "../shared/apiError";
import { withRequestTimeout } from "../shared/timeouts";
import { BreakAtSeparators } from "../ui/BreakAtSeparators";
import { ContentStack, InlineRow, Rows } from "../ui/layout";
import { Region } from "../ui/Region";
import { CheckResultBadge } from "../ui/status/CheckResultBadge";
import { StatusMark } from "../ui/status/StatusMark";
import { WrittenText } from "../ui/WrittenText";
import { lacksViewCapability } from "../workspace-session/capabilities";
import { parsePinnedCheckEvidence, selectionKey, selectionMatches } from "./helpers";
import ProwlerEvidenceMetadata, {
  parsePinnedProwlerCheck,
  PinnedProwlerCheckMetadata,
} from "./ProwlerEvidenceMetadata";
import { readAuditCheckRevision } from "./transport";
import type {
  AuditCheckEvidence,
  AuditSelection,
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
  onInspectCheck,
  onAuthFailure,
  headingLevel = 3,
}: {
  items: readonly SelectedProwlerEvidence[];
  prowlerChecks?: readonly PinnedCheckSelection[];
  access?: WorkspaceAccess;
  engagementId?: string;
  activeSelection?: AuditSelection;
  onInspectCheck?: (selection: AuditSelection) => void;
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
                      {exceptionActive && <StatusMark form="done" label="Excepted" />}
                    </InlineRow>
                  )}
                  description={
                    state.kind === "loading" ? (
                      <Spinner label={`Loading pinned Prowler finding ${selection.title}`} />
                    ) : state.kind === "error" ? (
                      <Banner
                        status="error"
                        role="alert"
                        title={state.message}
                        endContent={
                          <Button
                            type="button"
                            label="Retry"
                            variant="secondary"
                            onClick={() => retryCheck(selection)}
                          />
                        }
                      />
                    ) : parsedCheck ? (
                      <PinnedProwlerCheckMetadata
                        check={parsedCheck}
                        scanId={resolvedScanId}
                      />
                    ) : (
                      <Banner
                        status="error"
                        role="alert"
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
            {items.map(({ controlId, evidence }) => (
              <ListItem
                key={`${controlId}:${evidence.id}`}
                align="start"
                label={
                  <WrittenText>
                    Prowler {evidence.scannerVersion} · <BreakAtSeparators value={evidence.checkId} />
                  </WrittenText>
                }
                description={<ProwlerEvidenceMetadata controlId={controlId} evidence={evidence} />}
              />
            ))}
          </Rows>
        )}
      </ContentStack>
    </Region>
  );
}
