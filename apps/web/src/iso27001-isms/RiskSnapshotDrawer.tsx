import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { useQuery } from "@tanstack/react-query";
import { Fragment, type RefObject } from "react";
import type { WorkspaceAccess } from "../api";
import { NO_INDEPENDENT_APPROVER } from "../check-exceptions/approvalMark";
import { riskReviewDateLabel } from "../risk-register/acceptance";
import { formatRatingPair } from "../risk-register/riskStatus";
import { isNotFoundError } from "../shared/apiError";
import { DateText } from "../ui/DateText";
import { formatDate } from "../ui/format";
import { Identifier } from "../ui/Identifier";
import {
  ContentStack,
  DividerRows,
  Facts,
  InlineFact,
  InlineFacts,
  ItemLines,
  PageFailure,
  RequirementCode,
  TightStack,
} from "../ui/layout";
import { InfoDrawer } from "../ui/overlay/InfoDrawer";
import { PeekBlock } from "../ui/overlay/PeekBlock";
import { Person } from "../ui/Person";
import { PeekSkeleton } from "../ui/states/PageSkeleton";
import { DueText } from "../ui/status/DueText";
import { LifecycleText } from "../ui/status/LifecycleText";
import { WrittenText } from "../ui/WrittenText";
import { riskStrategyLabel } from "./labels";
import { riskAssessmentSnapshotDetailQuery } from "./queries";

export default function RiskSnapshotDrawer({
  access,
  snapshotId,
  exporting,
  returnFocusFallbackRef,
  onExport,
  onClose,
}: {
  access: WorkspaceAccess;
  snapshotId: string;
  exporting: boolean;
  returnFocusFallbackRef?: RefObject<HTMLElement | null>;
  onExport: (id: string) => void;
  onClose: () => void;
}) {
  const detailQuery = useQuery(riskAssessmentSnapshotDetailQuery(access, snapshotId));

  const snapshot = detailQuery.data?.snapshot;
  const isSnapshotNotFound = isNotFoundError(detailQuery.error);

  return (
    <InfoDrawer
      isOpen
      onClose={onClose}
      returnFocusFallbackRef={returnFocusFallbackRef}
      wholeTimes
      title={snapshot?.title ?? "Risk assessment snapshot"}
      subtitle={snapshot ? `Frozen on ${formatDate(snapshot.capturedOn)} · Immutable record` : undefined}
      footer={snapshot ? (
        <Button
          label="Export JSON"
          variant="secondary"
          isLoading={exporting}
          onClick={() => onExport(snapshot.id)}
        />
      ) : undefined}
    >
      {detailQuery.isLoading && !snapshot ? (
        <PeekSkeleton label="Loading frozen risk assessment snapshot" />
      ) : isSnapshotNotFound && !snapshot ? (
        <EmptyState
          isCompact
          headingLevel={3}
          title="Risk assessment snapshot not found"
          description="The requested risk assessment snapshot is unavailable in this workspace."
        />
      ) : detailQuery.isError && !snapshot ? (
        <PageFailure
          kind="load"
          title="Could not load risk assessment snapshot"
          onRetry={() => void detailQuery.refetch()}
        />
      ) : snapshot ? (
        <>
          <PeekBlock title="Snapshot metadata">
            <Facts placement="stack">
              <MetadataListItem label="Captured date">
                <DateText value={snapshot.capturedOn} />
              </MetadataListItem>
              <MetadataListItem label="Captured at">
                <DateText value={snapshot.capturedAt} withTime />
              </MetadataListItem>
              <MetadataListItem label="Captured by">
                <Person person={snapshot.capturedBy} inline />
              </MetadataListItem>
              <MetadataListItem label="Frozen risks">
                <Text hasTabularNumbers>{snapshot.riskCount}</Text>
              </MetadataListItem>
              <MetadataListItem label="Content fingerprint">
                <Identifier value={snapshot.contentDigest} label="content fingerprint" />
              </MetadataListItem>
            </Facts>
            {snapshot.notes && (
              <WrittenText color="secondary">{snapshot.notes}</WrittenText>
            )}
          </PeekBlock>

          <PeekBlock title="Frozen risk assessment method">
            {snapshot.method ? (
              <Facts placement="stack">
                <MetadataListItem label="Method">{snapshot.method.title}</MetadataListItem>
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
              <Text color="secondary">No workspace risk assessment method was documented when this snapshot was frozen.</Text>
            )}
          </PeekBlock>

          <PeekBlock title={`Frozen risks (${snapshot.risks.length})`}>
            {snapshot.risks.length === 0 ? (
              <Text color="secondary">No risks were recorded when this snapshot was frozen.</Text>
            ) : (
              <DividerRows aria-label="Frozen risks in snapshot">
                {snapshot.risks.map((risk) => (
                  <ContentStack key={`${risk.riskId}:${risk.riskRevision}`}>
                    <ItemLines
                      lead={risk.title}
                      supporting={(
                        <InlineFacts>
                          <InlineFact>Revision {risk.riskRevision}</InlineFact>
                          <InlineFact>
                            <Person person={risk.owner} secondary="Owner" inline size="supporting" />
                          </InlineFact>
                          <InlineFact>Treatment: {riskStrategyLabel(risk.treatment?.strategy)}</InlineFact>
                        </InlineFacts>
                      )}
                      body={risk.riskStatement}
                    />
                    <Facts placement="stack">
                      <MetadataListItem label="Inherent rating">
                        <Text>{formatRatingPair(risk.likelihood, risk.impact) ?? "Not assessed"}</Text>
                      </MetadataListItem>
                      <MetadataListItem label="Residual rating">
                        <Text>{formatRatingPair(risk.residualLikelihood, risk.residualImpact) ?? "Not assessed"}</Text>
                      </MetadataListItem>
                      {risk.treatment && (
                        <MetadataListItem label="Treatment rationale">
                          <WrittenText>{risk.treatment.rationale}</WrittenText>
                        </MetadataListItem>
                      )}
                      {risk.annexACodes.length > 0 && (
                        <MetadataListItem label="Annex A codes">
                          <Text>
                            {risk.annexACodes.map((code, index) => (
                              <Fragment key={code}>{index > 0 && ", "}<RequirementCode>{code}</RequirementCode></Fragment>
                            ))}
                          </Text>
                        </MetadataListItem>
                      )}
                      {risk.linkedControls.length > 0 && (
                        <MetadataListItem label="Linked controls">
                          <TightStack>
                            {risk.linkedControls.map((ctrl) => (
                              <Text key={ctrl.controlId}>
                                {ctrl.controlTitle} (rev {ctrl.controlRevision}
                                {ctrl.annexACitations.length > 0 ? ` · ${ctrl.annexACitations.join(", ")}` : ""})
                              </Text>
                            ))}
                          </TightStack>
                        </MetadataListItem>
                      )}
                      {risk.treatmentItems.length > 0 && (
                        <MetadataListItem label="Treatment plan items">
                          <TightStack>
                            {risk.treatmentItems.map((item) => (
                              <ItemLines
                                key={item.id}
                                lead={item.title}
                                supporting={(
                                  <InlineFacts>
                                    <InlineFact>
                                      <LifecycleText kind="treatment_item" state={item.status} size="supporting" />
                                    </InlineFact>
                                    <InlineFact>
                                      <Person person={item.owner} inline size="supporting" />
                                    </InlineFact>
                                    <InlineFact>
                                      <DueText
                                        date={item.dueOn}
                                        state={item.status === "completed" ? "none" : item.overdueAsOfCapture ? "overdue" : "due_soon"}
                                        size="supporting"
                                      />
                                    </InlineFact>
                                  </InlineFacts>
                                )}
                              />
                            ))}
                          </TightStack>
                        </MetadataListItem>
                      )}
                      {risk.acceptance && (() => {
                        const reviewLabel = riskReviewDateLabel(risk.acceptance.state);
                        const singleOperator = (risk.acceptance.state === "approved" || risk.acceptance.state === "review_due")
                          && risk.acceptance.decision?.singleOperator === true;
                        const statusMark = (
                          <LifecycleText
                            kind="risk_acceptance"
                            state={risk.acceptance.state}
                            detail={reviewLabel
                              ? <>{reviewLabel.toLowerCase()} <DateText value={risk.acceptance.reviewOn} /></>
                              : undefined}
                          />
                        );
                        return (
                          <MetadataListItem label="Risk acceptance">
                            {singleOperator ? (
                              <TightStack>
                                {statusMark}
                                <Text type="supporting" color="secondary">{NO_INDEPENDENT_APPROVER}</Text>
                              </TightStack>
                            ) : statusMark}
                          </MetadataListItem>
                        );
                      })()}
                      {risk.acceptance?.withdrawal && (
                        <MetadataListItem label="Withdrawn by">
                          <InlineFacts
                            tone="body"
                            items={[
                              <Person key="withdrawn-by" person={risk.acceptance.withdrawal.withdrawnBy} inline />,
                              <DateText key="withdrawn-at" value={risk.acceptance.withdrawal.withdrawnAt} withTime />,
                            ]}
                          />
                        </MetadataListItem>
                      )}
                      {risk.ownerAcceptance && (
                        <MetadataListItem label="Risk owner acceptance">
                          <InlineFacts
                            tone="body"
                            items={[
                              <Person key="owner" person={risk.ownerAcceptance.acceptedBy} inline />,
                              <DateText key="date" value={risk.ownerAcceptance.acceptedAt} />,
                            ]}
                          />
                        </MetadataListItem>
                      )}
                    </Facts>
                  </ContentStack>
                ))}
              </DividerRows>
            )}
          </PeekBlock>
        </>
      ) : null}
    </InfoDrawer>
  );
}
