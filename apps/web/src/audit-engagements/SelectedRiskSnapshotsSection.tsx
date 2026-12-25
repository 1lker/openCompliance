import { translate, inlineCount } from "../i18n/auditEngagements";
import { useTranslation } from "react-i18next";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { Selector } from "@astryxdesign/core/Selector";
import { Text } from "@astryxdesign/core/Text";
import { Fragment, useCallback, useEffect, useMemo, useRef, useState, type MutableRefObject, type RefObject } from "react";
import type { WorkspaceAccess } from "../api";
import { ControlScopeError } from "../controls/transport";
import { usePagedRecordsQuery } from "../data/usePagedRecordsQuery";
import { isAuthError, isNotFoundError, type ApiError } from "../shared/apiError";
import { ENGAGEMENT_RECORDS_MAX } from "../shared/limits";
import { DateText } from "../ui/DateText";
import { useActionToast } from "../ui/feedback";
import { formatDate } from "../ui/format";
import { Identifier } from "../ui/Identifier";
import { ContentStack, DividerRows, Facts, InlineFacts, InlineRow, ItemLines, PageFailure, Region, RequirementCode, RowWithAction, TightStack } from "../ui/layout";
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
import { useMissingInput } from "../ui/forms/useMissingInput";

function snapshotErrorMessage(error: unknown, fallback: string): string {
  if (!(error instanceof EngagementApiError)) return fallback;
  switch (error.code) {
    case "audit_selection_limit":
      return translate("thisEngagementAlreadyHoldsTheMaximumOfLimitSelected", { limit: inlineCount(ENGAGEMENT_RECORDS_MAX) });
    case "engagement_completed":
    case "engagement_revoked":
      return translate("thisEngagementIsClosedSoItsSelectionsCannotBe");
    case "conflict":
      return translate("thisRiskSnapshotAlreadyHasReviewerFeedbackAndCannot");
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
  const { t: auditT } = useTranslation("audit-engagements");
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
        label: auditT("snapshotOption", { title: item.title, date: formatDate(item.capturedOn), risks: auditT("counts.risk", { count: item.riskCount, value: inlineCount(item.riskCount) }) }),
      })),
    [auditT, snapshots.page?.items, heldSnapshotIds],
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
      toast.done(auditT("riskAssessmentSnapshotSelected"));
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
      setSubmitError(snapshotErrorMessage(failure, auditT("couldNotSelectTheRiskAssessmentSnapshotTryAgain")));
    } finally {
      if (controllerRef.current === controller) {
        controllerRef.current = null;
      }
    }
  }

  const { showMissing, missingStatus } = useMissingInput(selectedId ? null : ["snapshot", auditT("chooseAFrozenRiskAssessmentSnapshot")]);
  return (
    <FormDrawer
      title={auditT("selectRiskAssessmentSnapshot")}
      isOpen
      onClose={onClose}
      onSubmit={() => void submit()}
      submitLabel={auditT("selectSnapshot")}
      isSubmitting={selectMutation.isPending}
      isDirty={selectedId !== ""}
      onMissing={showMissing} disabledReason={snapshots.status !== "loading" && options.length === 0 ? auditT("chooseAFrozenRiskAssessmentSnapshot") : undefined}
      error={submitError || undefined}
      returnFocusFallbackRef={returnFocusFallbackRef}
    >
      {snapshots.status === "error" && (
        <PageFailure
          kind="load"
          title={auditT("couldNotLoadFrozenRiskAssessmentSnapshots")}
          onRetry={() => void snapshots.load(cursor)}
        />
      )}
      <Selector
        label={auditT("riskAssessmentSnapshot")} status={missingStatus("snapshot")}
        labelTooltip={auditT("frozenSnapshotsPreserveRatingsTreatmentPlansAndAcceptancesAs")}
        placeholder={snapshots.status === "loading" ? auditT("loadingSnapshots") : snapshots.page && options.length === 0 ? auditT("noOtherFrozenSnapshots") : auditT("chooseAFrozenSnapshot")}
        options={options}
        value={selectedId || null}
        onChange={(value) => { setSelectedId(value ?? ""); setSubmitError(""); }}
        hasClear
        isDisabled={selectMutation.isPending || snapshots.status === "loading" || options.length === 0}
      />
    </FormDrawer>
  );
}

function formatLevelPair(likelihood: FrozenRiskEntry["likelihood"], impact: FrozenRiskEntry["impact"]) {
  if (!likelihood && !impact) return null;
  return translate("ratingPair", {
    likelihood: likelihood ? translate("likelihoodLevel", { level: translate("riskLevels." + likelihood) }) : translate("noLikelihood"),
    impact: impact ? translate("impactLevel", { level: translate("riskLevels." + impact) }) : translate("noImpact"),
  });
}

function FrozenRiskBlock({ entry }: { entry: FrozenRiskEntry }) {
  const { t: auditT } = useTranslation("audit-engagements");
  const inherent = formatLevelPair(entry.likelihood, entry.impact) ?? auditT("notAssessed");
  const residual = formatLevelPair(entry.residualLikelihood, entry.residualImpact) ?? auditT("notAssessed");
  const treatment = entry.treatment ? translate("treatmentStrategies." + entry.treatment.strategy) : auditT("none");
  return (
    <ContentStack>
      <TightStack>
        <Text weight="semibold">{entry.title}</Text>
        <Text type="supporting" color="secondary" hasTabularNumbers>{auditT("revisionRevision", { revision: inlineCount(entry.riskRevision) })}</Text>
      </TightStack>
      <WrittenText>{entry.riskStatement}</WrittenText>
      <Facts placement="stack">
        <MetadataListItem label={auditT("owner")}>
          <Person person={entry.owner} inline />
        </MetadataListItem>
        <MetadataListItem label={auditT("inherentRating")}>
          <Text>{inherent}</Text>
        </MetadataListItem>
        <MetadataListItem label={auditT("residualRating")}>
          <Text>{residual}</Text>
        </MetadataListItem>
        <MetadataListItem label={auditT("treatment")}>
          <TightStack>
            <Text>{treatment}</Text>
            {entry.treatment?.rationale && <WrittenText>{entry.treatment.rationale}</WrittenText>}
          </TightStack>
        </MetadataListItem>
        {entry.annexACodes.length > 0 && (
          <MetadataListItem label={auditT("annexACodes")}>
            <InlineFacts
              tone="body"
              items={entry.annexACodes.map((code) => <RequirementCode key={code}>{code}</RequirementCode>)}
            />
          </MetadataListItem>
        )}
        {entry.linkedControls.length > 0 && (
          <MetadataListItem label={auditT("linkedControls")}>
            <Text>
              {entry.linkedControls.map((ctrl) => auditT("controltitleRevControlRevision", { controlTitle: ctrl.controlTitle, controlRevision: ctrl.controlRevision })).join(", ")}
            </Text>
          </MetadataListItem>
        )}
        {entry.acceptance && (() => {
          const singleOperator = (entry.acceptance.state === "approved" || entry.acceptance.state === "review_due")
            && entry.acceptance.decision?.singleOperator === true;
          const statusMark = <LifecycleText kind="risk_acceptance" state={entry.acceptance.state} />;
          return (
            <MetadataListItem label={auditT("acceptance")}>
              {singleOperator ? (
                <TightStack>
                  {statusMark}
                  <Text type="supporting" color="secondary">{auditT("noIndependentApprover")}</Text>
                </TightStack>
              ) : statusMark}
            </MetadataListItem>
          );
        })()}
        {entry.ownerAcceptance && (
          <MetadataListItem label={auditT("ownerSignOff2")}>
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
          <InlineRow>
            <Text type="label">{auditT("treatmentPlanItems")}</Text>
            <Text type="supporting" color="secondary" hasTabularNumbers>{inlineCount(entry.treatmentItems.length)}</Text>
          </InlineRow>
          <DividerRows kind="log" aria-label={auditT("treatmentPlanItemsForTitle", { title: entry.title })}>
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
  const { t: auditT } = useTranslation("audit-engagements");
  const snapshotQuery = useEngagementRiskSnapshot(access, engagementId, header?.id ?? null, isOpen);

  const queryError = snapshotQuery.error;
  useEffect(() => {
    if (!queryError) return;
    if (queryError instanceof ControlScopeError) onAuthFailure();
    else if (isNotFoundError(queryError)) onEngagementMissing();
  }, [queryError, onAuthFailure, onEngagementMissing]);

  const snapshot = snapshotQuery.data;
  const title = snapshot?.title ?? header?.title ?? auditT("riskAssessmentSnapshot");

  return (
    <InfoDrawer
      title={title}
      subtitle={header ? auditT("frozenRiskAssessmentSnapshotQuantity", { quantity: translate("counts.risk", { count: header.riskCount, value: inlineCount(header.riskCount) }) }) : undefined}
      isOpen={isOpen}
      onClose={onClose}
      returnFocusFallbackRef={returnFocusFallbackRef}
    >
      {snapshotQuery.isPending && !snapshot ? (
        <PeekSkeleton label={auditT("loadingFrozenRiskAssessmentSnapshot")} />
      ) : snapshotQuery.isError && !snapshot ? (
        <PageFailure
          kind="load"
          title={auditT("couldNotLoadTheFrozenRiskAssessmentSnapshot")}
          onRetry={() => void snapshotQuery.refetch()}
        />
      ) : snapshot ? (
        <>
          <PeekBlock title={auditT("snapshotDetails")}>
            <Facts placement="stack">
              <MetadataListItem label={auditT("capturedOn")}>
                <DateText value={snapshot.capturedOn} />
              </MetadataListItem>
              <MetadataListItem label={auditT("capturedBy")}>
                <Person person={snapshot.capturedBy} inline />
              </MetadataListItem>
              <MetadataListItem label={auditT("risksFrozen")}>
                <Text hasTabularNumbers>{inlineCount(snapshot.riskCount)}</Text>
              </MetadataListItem>
              <MetadataListItem label={auditT("contentFingerprint")}>
                <Identifier value={snapshot.contentDigest} label={auditT("contentFingerprint2")} />
              </MetadataListItem>
              {snapshot.notes && (
                <MetadataListItem label={auditT("notes")}>
                  <WrittenText>{snapshot.notes}</WrittenText>
                </MetadataListItem>
              )}
            </Facts>
          </PeekBlock>

          {latestDisposition && (
            <PeekBlock title={auditT("reviewerDisposition")}>
              <Facts placement="stack">
                <MetadataListItem label={auditT("conclusion")}>
                  <DispositionText
                    disposition={latestDisposition.disposition ?? "pending_review"}
                    reviewer={reviewerDisplayName(latestDisposition)}
                  />
                </MetadataListItem>
                <MetadataListItem label={auditT("recorded")}>
                  <DateText value={latestDisposition.recordedAt} withTime />
                </MetadataListItem>
                {latestDisposition.message && (
                  <MetadataListItem label={auditT("rationale")}>
                    <WrittenText>{latestDisposition.message}</WrittenText>
                  </MetadataListItem>
                )}
              </Facts>
            </PeekBlock>
          )}

          <PeekBlock title={auditT("riskAssessmentMethod")}>
            {snapshot.method ? (
              <Facts placement="stack">
                <MetadataListItem label={auditT("methodTitle")}>
                  <Text>{snapshot.method.title}</Text>
                </MetadataListItem>
                <MetadataListItem label={auditT("likelihoodScale")}>
                  <TightStack>
                    <Text>{auditT("valueWithLabel", { label: auditT("low"), value: snapshot.method.likelihoodCriteria.low })}</Text>
                    <Text>{auditT("valueWithLabel", { label: auditT("medium"), value: snapshot.method.likelihoodCriteria.medium })}</Text>
                    <Text>{auditT("valueWithLabel", { label: auditT("high"), value: snapshot.method.likelihoodCriteria.high })}</Text>
                  </TightStack>
                </MetadataListItem>
                <MetadataListItem label={auditT("impactScale")}>
                  <TightStack>
                    <Text>{auditT("valueWithLabel", { label: auditT("low"), value: snapshot.method.impactCriteria.low })}</Text>
                    <Text>{auditT("valueWithLabel", { label: auditT("medium"), value: snapshot.method.impactCriteria.medium })}</Text>
                    <Text>{auditT("valueWithLabel", { label: auditT("high"), value: snapshot.method.impactCriteria.high })}</Text>
                  </TightStack>
                </MetadataListItem>
                <MetadataListItem label={auditT("ratingCriteria")}>
                  <WrittenText>{snapshot.method.ratingMatrixNote}</WrittenText>
                </MetadataListItem>
                <MetadataListItem label={auditT("acceptanceCriteria")}>
                  <WrittenText>{snapshot.method.acceptanceCriteria}</WrittenText>
                </MetadataListItem>
                <MetadataListItem label={auditT("reviewCadence")}>
                  <WrittenText>{snapshot.method.reviewCadenceNote}</WrittenText>
                </MetadataListItem>
              </Facts>
            ) : (
              <Text color="secondary">{auditT("noDocumentedRiskAssessmentMethodWasRecordedWhenThis")}</Text>
            )}
          </PeekBlock>

          <PeekBlock title={auditT("frozenRisksValue")} count={snapshot.risks.length}>
            {snapshot.risks.length > 0 ? (
              <DividerRows aria-label={auditT("frozenRisks")}>
                {snapshot.risks.map((entry) => (
                  <FrozenRiskBlock key={entry.riskId} entry={entry} />
                ))}
              </DividerRows>
            ) : (
              <Text color="secondary">{auditT("noRisksWereRecordedWhenThisSnapshotWasFrozen")}</Text>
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
  const { t: auditT } = useTranslation("audit-engagements");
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
      toast.done(auditT("riskAssessmentSnapshotRemovedFromEngagement"));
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
      setRemoveError(snapshotErrorMessage(failure, auditT("couldNotRemoveTheSelectedRiskSnapshotTryAgain")));
    } finally {
      if (removeControllerRef.current === controller) {
        removeControllerRef.current = null;
      }
    }
  }

  return (
    <Region
      title={auditT("riskAssessmentSnapshots")}
      headingId="selected-risk-snapshots-heading"
      isFocusTarget
      level={2}
      meta={snapshots.length > 0 ? String(snapshots.length) : undefined}
      actions={canManage && access.role === "operator" ? (
        <Button
          label={auditT("selectSnapshot")}
          variant="secondary"
          onClick={(event) => {
            event.currentTarget.focus();
            setSelecting(true);
          }}
        />
      ) : undefined}
    >
      {snapshots.length > 0 ? (
        <DividerRows aria-label={auditT("selectedRiskAssessmentSnapshots")}>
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
                          <Fragment key="captured">{auditT("captured")} <DateText value={snapshot.capturedOn} /></Fragment>,
                          <Person key="by" person={snapshot.capturedBy} inline size="supporting" />,
                          translate("counts.risk", { count: snapshot.riskCount, value: inlineCount(snapshot.riskCount) }),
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
                      label={auditT("inspect")}
                      aria-label={auditT("inspectTitle", { title: snapshot.title })}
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
                        label={auditT("moreActionsForTitle", { title: snapshot.title })}
                        alignment="end"
                        items={[{
                          label: auditT("removeFromEngagement"),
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
          title={auditT("noRiskAssessmentSnapshotsSelected")}
          description={auditT("selectOneOrMoreFrozenRiskAssessmentSnapshotsTo")}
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
            title={auditT("removeTitleFromThisEngagement", { title: activeRemoving.title })}
            description={auditT("theAuditTeamWillNoLongerSeeThisFrozen")}
            error={removeError || undefined}
            actionLabel={auditT("remove")}
            actionVariant="destructive"
            cancelLabel={auditT("cancel")}
            isBusy={removeMutation.isPending}
            returnFocusFallbackRef={headingFallbackRef}
            onConfirm={() => void confirmRemove(activeRemoving)}
          />
        )}
      </OverlayPresence>
    </Region>
  );
}
