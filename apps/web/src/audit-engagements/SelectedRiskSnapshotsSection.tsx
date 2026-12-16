import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { Selector } from "@astryxdesign/core/Selector";
import { Text } from "@astryxdesign/core/Text";
import { Fragment, useCallback, useEffect, useMemo, useRef, useState, type MutableRefObject, type RefObject } from "react";
import type { WorkspaceAccess } from "../api";
import { NO_INDEPENDENT_APPROVER } from "../check-exceptions/approvalMark";
import { ControlScopeError } from "../controls/transport";
import { usePagedRecordsQuery } from "../data/usePagedRecordsQuery";
import { isAuthError, isNotFoundError, type ApiError } from "../shared/apiError";
import { SELECTION_LIST_MAX } from "../shared/limits";
import { formatLevelPair } from "../risk-register/riskStatus";
import { treatmentStrategies } from "../risk-register/transport";
import { DateText } from "../ui/DateText";
import { useActionToast } from "../ui/feedback";
import { formatDate } from "../ui/format";
import { Identifier } from "../ui/Identifier";
import { ContentStack, DividerRows, Facts, InlineFacts, ItemLines, PageFailure, Region, RequirementCode, RowWithAction, TightStack } from "../ui/layout";
import { ConfirmDialog } from "../ui/overlay/Dialogs";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { InfoDrawer } from "../ui/overlay/InfoDrawer";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { PeekBlock } from "../ui/overlay/PeekBlock";
import { Person } from "../ui/Person";
import { PeekSkeleton } from "../ui/states/PageSkeleton";
import { DispositionText } from "../ui/status/DispositionText";
import { DueText } from "../ui/status/DueText";
import { LifecycleText } from "../ui/status/LifecycleText";
import { WrittenText } from "../ui/WrittenText";
import { reviewerDisplayName } from "./helpers";
import { listRiskAssessmentSnapshots } from "./iso27001Transport";
import {
  assuranceChoiceKeys,
  useEngagementRiskSnapshot,
  useRemoveEngagementRiskSnapshot,
  useSelectEngagementRiskSnapshot,
} from "./queries";
import { ReviewerFeedbackActions } from "./ReviewerFeedbackForms";
import {
  EngagementApiError,
  type AuditFeedbackEvent,
  type FrozenRiskEntry,
  type RiskAssessmentSnapshotHeader,
} from "./types";

function snapshotErrorMessage(error: unknown, fallback: string): string {
  if (!(error instanceof EngagementApiError)) return fallback;
  switch (error.code) {
    case "audit_selection_limit":
      return `This engagement already holds the maximum of ${SELECTION_LIST_MAX} selected records.`;
    case "engagement_completed":
    case "engagement_revoked":
      return "This engagement is closed, so its selections cannot be changed.";
    case "conflict":
      return "This risk snapshot already has reviewer feedback and cannot be removed.";
    default:
      return fallback;
  }
}

/**
 * Operator-only FormDrawer to attach a frozen Risk Assessment Snapshot to an open engagement.
 * Mounted ONLY when opened by an operator; reviewers NEVER call `/api/program/risks/snapshots`.
 */
function SelectRiskSnapshotDrawer({
  access,
  engagementId,
  heldSnapshotIds,
  returnFocusFallbackRef,
  onSelected,
  onClose,
  onEngagementMissing,
  onAuthFailure,
}: {
  access: WorkspaceAccess;
  engagementId: string;
  heldSnapshotIds: readonly string[];
  returnFocusFallbackRef?: RefObject<HTMLElement | null>;
  onSelected: () => void;
  onClose: () => void;
  onEngagementMissing: () => void;
  onAuthFailure: (error?: ApiError) => void;
}) {
  const toast = useActionToast();
  const [selectedId, setSelectedId] = useState("");
  const [submitError, setSubmitError] = useState("");
  const selectMutation = useSelectEngagementRiskSnapshot(access, engagementId);
  const controllerRef = useRef<AbortController | null>(null);
  const scopeKey = `${access.workspaceId}:${access.memberId}`;

  useEffect(() => () => {
    controllerRef.current?.abort();
    controllerRef.current = null;
  }, [scopeKey]);

  const readSnapshots = useCallback(
    (before: string | null, signal: AbortSignal) => listRiskAssessmentSnapshots(access, before, signal),
    [access],
  );
  const snapshots = usePagedRecordsQuery(assuranceChoiceKeys.riskSnapshots(access), readSnapshots);
  const cursor = snapshots.page?.nextBefore ?? null;
  const load = useRef(snapshots.load);
  load.current = snapshots.load;
  useEffect(() => {
    if (cursor !== null && snapshots.status === "ready" && !snapshots.busy) {
      void load.current(cursor);
    }
  }, [cursor, snapshots.status, snapshots.busy]);

  const options = useMemo(
    () => (snapshots.page?.items ?? [])
      .filter((item) => !heldSnapshotIds.includes(item.id))
      .map((item) => ({
        value: item.id,
        label: `${item.title} (${formatDate(item.capturedOn)}, ${item.riskCount} ${item.riskCount === 1 ? "risk" : "risks"})`,
      })),
    [snapshots.page?.items, heldSnapshotIds],
  );

  async function submit() {
    if (!selectedId || selectMutation.isPending) return;
    controllerRef.current?.abort();
    const controller = new AbortController();
    controllerRef.current = controller;
    setSubmitError("");
    try {
      await selectMutation.mutateAsync({ snapshotId: selectedId, signal: controller.signal });
      if (controller.signal.aborted) return;
      toast.done("Risk assessment snapshot selected.");
      onSelected();
    } catch (failure: unknown) {
      if (controller.signal.aborted) return;
      if (isAuthError(failure)) return;
      if (failure instanceof ControlScopeError) {
        onAuthFailure();
        return;
      }
      if (isNotFoundError(failure)) {
        onEngagementMissing();
        return;
      }
      setSubmitError(snapshotErrorMessage(failure, "Could not select the risk assessment snapshot. Try again."));
    } finally {
      if (controllerRef.current === controller) {
        controllerRef.current = null;
      }
    }
  }

  return (
    <FormDrawer
      title="Select risk assessment snapshot"
      isOpen
      onClose={onClose}
      onSubmit={() => void submit()}
      submitLabel="Select snapshot"
      isSubmitting={selectMutation.isPending}
      isDirty={selectedId !== ""}
      disabledReason={!selectedId ? "Choose a frozen risk assessment snapshot." : undefined}
      error={submitError || undefined}
      returnFocusFallbackRef={returnFocusFallbackRef}
    >
      {snapshots.status === "error" && (
        <PageFailure
          kind="load"
          title="Could not load frozen risk assessment snapshots."
          onRetry={() => void snapshots.load(cursor)}
        />
      )}
      <Selector
        label="Risk assessment snapshot"
        description="Frozen snapshots preserve ratings, treatment plans and acceptances as captured."
        placeholder={snapshots.status === "loading" ? "Loading snapshots…" : options.length > 0 ? "Choose a frozen snapshot" : "No other frozen snapshots"}
        options={options}
        value={selectedId || null}
        onChange={(value) => { setSelectedId(value ?? ""); setSubmitError(""); }}
        hasClear
        isDisabled={selectMutation.isPending || snapshots.status === "loading" || options.length === 0}
      />
    </FormDrawer>
  );
}

function FrozenRiskBlock({ entry }: { entry: FrozenRiskEntry }) {
  const inherent = formatLevelPair(entry.likelihood, entry.impact) ?? "Not assessed";
  const residual = formatLevelPair(entry.residualLikelihood, entry.residualImpact) ?? "Not assessed";
  const treatment = entry.treatment ? treatmentStrategies[entry.treatment.strategy] : "None";
  return (
    <ContentStack>
      <TightStack>
        <Text weight="semibold">{entry.title}</Text>
        <Text type="supporting" color="secondary" hasTabularNumbers>Revision {entry.riskRevision}</Text>
      </TightStack>
      <WrittenText>{entry.riskStatement}</WrittenText>
      <Facts placement="stack">
        <MetadataListItem label="Owner">
          <Person person={entry.owner} inline />
        </MetadataListItem>
        <MetadataListItem label="Inherent rating">
          <Text>{inherent}</Text>
        </MetadataListItem>
        <MetadataListItem label="Residual rating">
          <Text>{residual}</Text>
        </MetadataListItem>
        <MetadataListItem label="Treatment">
          <TightStack>
            <Text>{treatment}</Text>
            {entry.treatment?.rationale && <WrittenText>{entry.treatment.rationale}</WrittenText>}
          </TightStack>
        </MetadataListItem>
        {entry.annexACodes.length > 0 && (
          <MetadataListItem label="Annex A codes">
            <InlineFacts
              tone="body"
              items={entry.annexACodes.map((code) => <RequirementCode key={code}>{code}</RequirementCode>)}
            />
          </MetadataListItem>
        )}
        {entry.linkedControls.length > 0 && (
          <MetadataListItem label="Linked controls">
            <Text>
              {entry.linkedControls.map((ctrl) => `${ctrl.controlTitle} (rev ${ctrl.controlRevision})`).join(", ")}
            </Text>
          </MetadataListItem>
        )}
        {entry.acceptance && (() => {
          const singleOperator = (entry.acceptance.state === "approved" || entry.acceptance.state === "review_due")
            && entry.acceptance.decision?.singleOperator === true;
          const statusMark = <LifecycleText kind="risk_acceptance" state={entry.acceptance.state} />;
          return (
            <MetadataListItem label="Acceptance">
              {singleOperator ? (
                <TightStack>
                  {statusMark}
                  <Text type="supporting" color="secondary">{NO_INDEPENDENT_APPROVER}</Text>
                </TightStack>
              ) : statusMark}
            </MetadataListItem>
          );
        })()}
        {entry.ownerAcceptance && (
          <MetadataListItem label="Owner sign-off">
            <InlineFacts
              items={[
                <Person key="owner" person={entry.ownerAcceptance.acceptedBy} inline size="supporting" />,
                <DateText key="date" value={entry.ownerAcceptance.acceptedAt} withTime />,
              ]}
            />
          </MetadataListItem>
        )}
      </Facts>
      {entry.treatmentItems.length > 0 && (
        <TightStack>
          <Text type="label">Treatment plan items ({entry.treatmentItems.length})</Text>
          <DividerRows kind="log" aria-label={`Treatment plan items for ${entry.title}`}>
            {entry.treatmentItems.map((item) => (
              <TightStack key={item.id}>
                <Text weight="semibold">{item.title}</Text>
                <InlineFacts
                  items={[
                    <LifecycleText key="status" kind="treatment_item" state={item.status} size="supporting" />,
                    <Person key="owner" person={item.owner} inline size="supporting" />,
                    <DueText
                      key="due"
                      date={item.dueOn}
                      state={item.status === "completed" ? "none" : item.overdueAsOfCapture ? "overdue" : "due_soon"}
                      size="supporting"
                    />,
                    item.controlTitle ?? undefined,
                  ]}
                />
              </TightStack>
            ))}
          </DividerRows>
        </TightStack>
      )}
    </ContentStack>
  );
}

/**
 * Read-only `InfoDrawer` inspecting one frozen Risk Assessment Snapshot selected in this engagement
 * via `GET /api/audit-engagements/{id}/risk-snapshots/{snapshot_id}`.
 */
function RiskSnapshotInspectorDrawer({
  access,
  engagementId,
  header,
  latestDisposition,
  isOpen,
  returnFocusFallbackRef,
  onClose,
  onEngagementMissing,
  onAuthFailure,
}: {
  access: WorkspaceAccess;
  engagementId: string;
  header: RiskAssessmentSnapshotHeader | undefined;
  latestDisposition?: AuditFeedbackEvent;
  isOpen: boolean;
  returnFocusFallbackRef?: RefObject<HTMLElement | null>;
  onClose: () => void;
  onEngagementMissing: () => void;
  onAuthFailure: (error?: ApiError) => void;
}) {
  const snapshotQuery = useEngagementRiskSnapshot(access, engagementId, header?.id ?? null, isOpen);

  const queryError = snapshotQuery.error;
  useEffect(() => {
    if (!queryError) return;
    if (queryError instanceof ControlScopeError) onAuthFailure();
    else if (isNotFoundError(queryError)) onEngagementMissing();
  }, [queryError, onAuthFailure, onEngagementMissing]);

  const snapshot = snapshotQuery.data;
  const title = snapshot?.title ?? header?.title ?? "Risk assessment snapshot";

  return (
    <InfoDrawer
      title={title}
      subtitle={header ? `Frozen risk assessment snapshot · ${header.riskCount} ${header.riskCount === 1 ? "risk" : "risks"}` : undefined}
      isOpen={isOpen}
      onClose={onClose}
      returnFocusFallbackRef={returnFocusFallbackRef}
    >
      {snapshotQuery.isPending && !snapshot ? (
        <PeekSkeleton label="Loading frozen risk assessment snapshot" />
      ) : snapshotQuery.isError && !snapshot ? (
        <PageFailure
          kind="load"
          title="Could not load the frozen risk assessment snapshot."
          onRetry={() => void snapshotQuery.refetch()}
        />
      ) : snapshot ? (
        <>
          <PeekBlock title="Snapshot details">
            <Facts placement="stack">
              <MetadataListItem label="Captured on">
                <DateText value={snapshot.capturedOn} />
              </MetadataListItem>
              <MetadataListItem label="Captured by">
                <Person person={snapshot.capturedBy} inline />
              </MetadataListItem>
              <MetadataListItem label="Risks frozen">
                <Text hasTabularNumbers>{snapshot.riskCount}</Text>
              </MetadataListItem>
              <MetadataListItem label="Content fingerprint">
                <Identifier value={snapshot.contentDigest} label="content fingerprint" />
              </MetadataListItem>
              {snapshot.notes && (
                <MetadataListItem label="Notes">
                  <WrittenText>{snapshot.notes}</WrittenText>
                </MetadataListItem>
              )}
            </Facts>
          </PeekBlock>

          {latestDisposition && (
            <PeekBlock title="Reviewer disposition">
              <Facts placement="stack">
                <MetadataListItem label="Conclusion">
                  <DispositionText
                    disposition={latestDisposition.disposition ?? "pending_review"}
                    reviewer={reviewerDisplayName(latestDisposition)}
                  />
                </MetadataListItem>
                <MetadataListItem label="Recorded">
                  <DateText value={latestDisposition.recordedAt} withTime />
                </MetadataListItem>
                {latestDisposition.message && (
                  <MetadataListItem label="Rationale">
                    <WrittenText>{latestDisposition.message}</WrittenText>
                  </MetadataListItem>
                )}
              </Facts>
            </PeekBlock>
          )}

          <PeekBlock title="Risk assessment method">
            {snapshot.method ? (
              <Facts placement="stack">
                <MetadataListItem label="Method title">
                  <Text>{snapshot.method.title}</Text>
                </MetadataListItem>
                <MetadataListItem label="Likelihood scale">
                  <TightStack>
                    <Text>Low: {snapshot.method.likelihoodCriteria.low}</Text>
                    <Text>Medium: {snapshot.method.likelihoodCriteria.medium}</Text>
                    <Text>High: {snapshot.method.likelihoodCriteria.high}</Text>
                  </TightStack>
                </MetadataListItem>
                <MetadataListItem label="Impact scale">
                  <TightStack>
                    <Text>Low: {snapshot.method.impactCriteria.low}</Text>
                    <Text>Medium: {snapshot.method.impactCriteria.medium}</Text>
                    <Text>High: {snapshot.method.impactCriteria.high}</Text>
                  </TightStack>
                </MetadataListItem>
                <MetadataListItem label="Rating criteria">
                  <WrittenText>{snapshot.method.ratingMatrixNote}</WrittenText>
                </MetadataListItem>
                <MetadataListItem label="Acceptance criteria">
                  <WrittenText>{snapshot.method.acceptanceCriteria}</WrittenText>
                </MetadataListItem>
                <MetadataListItem label="Review cadence">
                  <WrittenText>{snapshot.method.reviewCadenceNote}</WrittenText>
                </MetadataListItem>
              </Facts>
            ) : (
              <Text color="secondary">No documented risk assessment method was recorded when this snapshot was frozen.</Text>
            )}
          </PeekBlock>

          <PeekBlock title={`Frozen risks (${snapshot.risks.length})`}>
            {snapshot.risks.length > 0 ? (
              <DividerRows aria-label="Frozen risks">
                {snapshot.risks.map((entry) => (
                  <FrozenRiskBlock key={entry.riskId} entry={entry} />
                ))}
              </DividerRows>
            ) : (
              <Text color="secondary">No risks were recorded when this snapshot was frozen.</Text>
            )}
          </PeekBlock>
        </>
      ) : null}
    </InfoDrawer>
  );
}

/**
 * Displays the engagement's selected frozen Risk Assessment Snapshots for both operators and
 * assigned reviewers, keeping reviewer dispositions separate from organisational risk ratings.
 */
export default function SelectedRiskSnapshotsSection({
  access,
  engagementId,
  snapshots,
  dispositionsBySnapshotId,
  canManage,
  canReview,
  inspectorRef,
  onChanged,
  onFeedbackCommitted,
  onEngagementMissing,
  onAuthFailure,
}: {
  access: WorkspaceAccess;
  engagementId: string;
  snapshots: readonly RiskAssessmentSnapshotHeader[];
  dispositionsBySnapshotId: ReadonlyMap<string, readonly AuditFeedbackEvent[]>;
  canManage: boolean;
  canReview: boolean;
  inspectorRef?: MutableRefObject<((snapshotId: string) => void) | null>;
  onChanged: () => void;
  onFeedbackCommitted: () => void;
  onEngagementMissing: () => void;
  onAuthFailure: (error?: ApiError) => void;
}) {
  const toast = useActionToast();
  const [inspectingId, setInspectingId] = useState<string | null>(null);
  const [selecting, setSelecting] = useState(false);
  const [removing, setRemoving] = useState<RiskAssessmentSnapshotHeader | null>(null);
  const [removeError, setRemoveError] = useState("");
  const removeMutation = useRemoveEngagementRiskSnapshot(access, engagementId);
  const removeControllerRef = useRef<AbortController | null>(null);
  const headingFallbackRef = useRef<HTMLElement | null>(null);
  const scopeKey = `${access.workspaceId}:${access.memberId}`;

  useEffect(() => {
    headingFallbackRef.current = document.getElementById("selected-risk-snapshots-heading");
  }, []);

  useEffect(() => () => {
    removeControllerRef.current?.abort();
    removeControllerRef.current = null;
  }, [scopeKey]);

  useEffect(() => {
    if (!inspectorRef) return;
    inspectorRef.current = (snapshotId: string) => setInspectingId(snapshotId);
    return () => {
      inspectorRef.current = null;
    };
  }, [inspectorRef]);

  const inspectingHeader = snapshots.find((item) => item.id === inspectingId);

  async function confirmRemove(target: RiskAssessmentSnapshotHeader) {
    if (removeMutation.isPending) return;
    removeControllerRef.current?.abort();
    const controller = new AbortController();
    removeControllerRef.current = controller;
    setRemoveError("");
    try {
      await removeMutation.mutateAsync({ snapshotId: target.id, signal: controller.signal });
      if (controller.signal.aborted) return;
      setRemoving(null);
      toast.done("Risk assessment snapshot removed from engagement.");
      onChanged();
    } catch (failure: unknown) {
      if (controller.signal.aborted) return;
      if (isAuthError(failure)) return;
      if (failure instanceof ControlScopeError) {
        onAuthFailure();
        return;
      }
      if (isNotFoundError(failure)) {
        setRemoving(null);
        onEngagementMissing();
        return;
      }
      setRemoveError(snapshotErrorMessage(failure, "Could not remove the selected risk snapshot. Try again."));
    } finally {
      if (removeControllerRef.current === controller) {
        removeControllerRef.current = null;
      }
    }
  }

  return (
    <Region
      title="Risk assessment snapshots"
      headingId="selected-risk-snapshots-heading"
      isFocusTarget
      level={2}
      meta={snapshots.length > 0 ? String(snapshots.length) : undefined}
      description="Frozen point-in-time risk assessments selected for this engagement."
      actions={canManage && access.role === "operator" ? (
        <Button
          label="Select snapshot"
          variant="secondary"
          onClick={(event) => {
            event.currentTarget.focus();
            setSelecting(true);
          }}
        />
      ) : undefined}
    >
      {snapshots.length > 0 ? (
        <DividerRows aria-label="Selected risk assessment snapshots">
          {snapshots.map((snapshot) => {
            const latestDisposition = dispositionsBySnapshotId.get(snapshot.id)?.[0];
            return (
              <RowWithAction
                key={snapshot.id}
                summary={(
                  <ItemLines
                    lead={snapshot.title}
                    supporting={(
                      <InlineFacts
                        items={[
                          <Fragment key="captured">Captured <DateText value={snapshot.capturedOn} /></Fragment>,
                          <Person key="by" person={snapshot.capturedBy} inline size="supporting" />,
                          `${snapshot.riskCount} ${snapshot.riskCount === 1 ? "risk" : "risks"}`,
                        ]}
                      />
                    )}
                    body={latestDisposition ? (
                      <DispositionText
                        disposition={latestDisposition.disposition ?? "pending_review"}
                        reviewer={reviewerDisplayName(latestDisposition)}
                      />
                    ) : undefined}
                  />
                )}
                action={(
                  <>
                    <Button
                      label="Inspect"
                      aria-label={`Inspect ${snapshot.title}`}
                      variant="ghost"
                      onClick={(event) => {
                        event.currentTarget.focus();
                        setInspectingId(snapshot.id);
                      }}
                    />
                    {canReview && (
                      <ReviewerFeedbackActions
                        access={access}
                        engagementId={engagementId}
                        selection={{ kind: "risk_snapshot", snapshotId: snapshot.id }}
                        subjectLabel={snapshot.title}
                        buttonVariant="ghost"
                        onCommitted={onFeedbackCommitted}
                        onEngagementMissing={onEngagementMissing}
                        onAuthFailure={onAuthFailure}
                      />
                    )}
                    {canManage && access.role === "operator" && (
                      <MoreMenu
                        label={`More actions for ${snapshot.title}`}
                        alignment="end"
                        items={[{
                          label: "Remove from engagement",
                          variant: "destructive",
                          onClick: () => { setRemoveError(""); setRemoving(snapshot); },
                        }]}
                      />
                    )}
                  </>
                )}
              />
            );
          })}
        </DividerRows>
      ) : (
        <EmptyState
          isCompact
          headingLevel={3}
          title="No risk assessment snapshots selected"
          description="Select one or more frozen risk assessment snapshots to share with the audit team."
        />
      )}

      <OverlayPresence value={inspectingId && inspectingHeader ? { id: inspectingId, header: inspectingHeader } : null}>
        {(active) => (
          <RiskSnapshotInspectorDrawer
            key={active.id}
            access={access}
            engagementId={engagementId}
            header={active.header}
            latestDisposition={dispositionsBySnapshotId.get(active.header.id)?.[0]}
            isOpen
            returnFocusFallbackRef={headingFallbackRef}
            onClose={() => setInspectingId(null)}
            onEngagementMissing={onEngagementMissing}
            onAuthFailure={onAuthFailure}
          />
        )}
      </OverlayPresence>

      <OverlayPresence value={selecting && canManage && access.role === "operator"}>
        <SelectRiskSnapshotDrawer
          access={access}
          engagementId={engagementId}
          heldSnapshotIds={snapshots.map((item) => item.id)}
          returnFocusFallbackRef={headingFallbackRef}
          onSelected={() => {
            setSelecting(false);
            onChanged();
          }}
          onClose={() => setSelecting(false)}
          onEngagementMissing={() => {
            setSelecting(false);
            onEngagementMissing();
          }}
          onAuthFailure={onAuthFailure}
        />
      </OverlayPresence>

      <OverlayPresence value={removing}>
        {(activeRemoving) => (
          <ConfirmDialog
            isOpen
            onClose={() => { if (!removeMutation.isPending) { setRemoving(null); setRemoveError(""); } }}
            title={`Remove ${activeRemoving.title} from this engagement?`}
            description="The audit team will no longer see this frozen risk assessment snapshot in this engagement. The snapshot stays preserved in your risk workspace."
            error={removeError || undefined}
            actionLabel="Remove"
            actionVariant="destructive"
            cancelLabel="Cancel"
            isBusy={removeMutation.isPending}
            returnFocusFallbackRef={headingFallbackRef}
            onConfirm={() => void confirmRemove(activeRemoving)}
          />
        )}
      </OverlayPresence>
    </Region>
  );
}
