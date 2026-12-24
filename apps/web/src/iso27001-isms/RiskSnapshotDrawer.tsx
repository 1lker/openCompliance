import { formatCount, formatDate, translate } from "../i18n/incidents-actions-registers";
import { useTranslation } from "react-i18next";
import { Button } from "@astryxdesign/core/Button";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { useQuery } from "@tanstack/react-query";
import { Fragment, type RefObject } from "react";
import type { WorkspaceAccess } from "../api";
import { riskReviewDateLabel } from "../risk-register/acceptance";
import { formatLevelPair } from "./labels";
import { isNotFoundError } from "../shared/apiError";
import { DateText } from "../ui/DateText";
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
import { RegisterLifecycle } from "../i18n/RegisterLifecycle";
import { WrittenText } from "../ui/WrittenText";
import { riskStrategyLabel } from "./labels";
import { riskAssessmentSnapshotDetailQuery } from "./queries";
import type { RiskSnapshotFormat } from "./transport";
import { PeekNotFound } from "../ui/states";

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
  onExport: (id: string, format: RiskSnapshotFormat) => void;
  onClose: () => void;
}) {
  const { t } = useTranslation("incidents-actions-registers");
  const detailQuery = useQuery(riskAssessmentSnapshotDetailQuery(access, snapshotId));

  const snapshot = detailQuery.data?.snapshot;
  const isSnapshotNotFound = isNotFoundError(detailQuery.error);

  return (
    <InfoDrawer
      isOpen
      onClose={onClose}
      returnFocusFallbackRef={returnFocusFallbackRef}
      wholeTimes
      title={snapshot?.title ?? t("riskAssessmentSnapshot")}
      subtitle={snapshot ? t("frozenOnImmutableRecord", { value: formatDate(snapshot.capturedOn) }) : undefined}
      footer={snapshot ? (
        <>
          <Button label={t("downloadFormat", { name: t("pdf") })} variant="secondary" isLoading={exporting}
            onClick={() => onExport(snapshot.id, "pdf")} />
          <Button label={t("exportJSON")} variant="secondary" isDisabled={exporting}
            onClick={() => onExport(snapshot.id, "json")} />
          <MoreMenu label={t("actionsFor", { title: snapshot.title })} alignment="end" placement="above" isDisabled={exporting}
            items={[
              { label: t("downloadFormat", { name: t("docx") }), onClick: () => onExport(snapshot.id, "docx") },
            ]} />
        </>
      ) : undefined}
    >
      {detailQuery.isLoading && !snapshot ? (
        <PeekSkeleton label={t("loadingFrozenRiskAssessmentSnapshot")} />
      ) : isSnapshotNotFound && !snapshot ? (
        <PeekNotFound title={t("riskAssessmentSnapshotNotFound")} description={t("theRequestedRiskAssessmentSnapshotIsUnavailable")} />
      ) : detailQuery.isError && !snapshot ? (
        <PageFailure
          kind="load"
          title={t("couldNotLoadRiskAssessmentSnapshot")}
          onRetry={() => void detailQuery.refetch()}
        />
      ) : snapshot ? (
        <>
          <PeekBlock title={t("snapshotMetadata")}>
            <Facts placement="stack">
              <MetadataListItem label={t("capturedDate")}>
                <DateText value={snapshot.capturedOn} />
              </MetadataListItem>
              <MetadataListItem label={t("capturedAt")}>
                <DateText value={snapshot.capturedAt} withTime />
              </MetadataListItem>
              <MetadataListItem label={t("capturedBy")}>
                <Person person={snapshot.capturedBy} inline />
              </MetadataListItem>
              <MetadataListItem label={t("frozenRisks")}>
                <Text hasTabularNumbers>{formatCount(snapshot.riskCount)}</Text>
              </MetadataListItem>
              <MetadataListItem label={t("contentFingerprint")}>
                <Identifier value={snapshot.contentDigest} label={t("contentFingerprintLabel")} />
              </MetadataListItem>
            </Facts>
            {snapshot.notes && (
              <WrittenText color="secondary">{snapshot.notes}</WrittenText>
            )}
          </PeekBlock>

          <PeekBlock title={t("frozenRiskAssessmentMethod")}>
            {snapshot.method ? (
              <Facts placement="stack">
                <MetadataListItem label={t("method")}>{snapshot.method.title}</MetadataListItem>
                <MetadataListItem label={t("likelihoodScale")}>
                  <TightStack>
                    <Text>{t("lowCriteria", { low: snapshot.method.likelihoodCriteria.low })}</Text>
                    <Text>{t("mediumCriteria", { medium: snapshot.method.likelihoodCriteria.medium })}</Text>
                    <Text>{t("highCriteria", { high: snapshot.method.likelihoodCriteria.high })}</Text>
                  </TightStack>
                </MetadataListItem>
                <MetadataListItem label={t("impactScale")}>
                  <TightStack>
                    <Text>{t("lowCriteria", { low: snapshot.method.impactCriteria.low })}</Text>
                    <Text>{t("mediumCriteria", { medium: snapshot.method.impactCriteria.medium })}</Text>
                    <Text>{t("highCriteria", { high: snapshot.method.impactCriteria.high })}</Text>
                  </TightStack>
                </MetadataListItem>
                <MetadataListItem label={t("ratingCriteria")}>
                  <WrittenText>{snapshot.method.ratingMatrixNote}</WrittenText>
                </MetadataListItem>
                <MetadataListItem label={t("acceptanceCriteria")}>
                  <WrittenText>{snapshot.method.acceptanceCriteria}</WrittenText>
                </MetadataListItem>
                <MetadataListItem label={t("reviewCadence")}>
                  <WrittenText>{snapshot.method.reviewCadenceNote}</WrittenText>
                </MetadataListItem>
              </Facts>
            ) : (
              <Text color="secondary">{t("noWorkspaceRiskAssessmentMethodWasDocumented")}</Text>
            )}
          </PeekBlock>

          <PeekBlock title={t("frozenRiskCount", { length: formatCount(snapshot.risks.length) })}>
            {snapshot.risks.length === 0 ? (
              <Text color="secondary">{t("noRisksWereRecordedWhenThisSnapshot")}</Text>
            ) : (
              <DividerRows aria-label={t("frozenRisksInSnapshot")}>
                {snapshot.risks.map((risk) => (
                  <ContentStack key={`${risk.riskId}:${risk.riskRevision}`}>
                    <ItemLines
                      lead={risk.title}
                      supporting={(
                        <InlineFacts>
                          <InlineFact>{t("riskRevision", { riskRevision: formatCount(risk.riskRevision) })}</InlineFact>
                          <InlineFact>
                            <Person person={risk.owner} secondary={t("owner")} inline size="supporting" />
                          </InlineFact>
                          <InlineFact>{t("treatment", { value: riskStrategyLabel(risk.treatment?.strategy) })}</InlineFact>
                        </InlineFacts>
                      )}
                      body={risk.riskStatement}
                    />
                    <Facts placement="stack">
                      <MetadataListItem label={t("inherentRating")}>
                        <Text>{formatLevelPair(risk.likelihood, risk.impact) ?? t("notAssessed")}</Text>
                      </MetadataListItem>
                      <MetadataListItem label={t("residualRating")}>
                        <Text>{formatLevelPair(risk.residualLikelihood, risk.residualImpact) ?? t("notAssessed")}</Text>
                      </MetadataListItem>
                      {risk.treatment && (
                        <MetadataListItem label={t("treatmentRationale")}>
                          <WrittenText>{risk.treatment.rationale}</WrittenText>
                        </MetadataListItem>
                      )}
                      {risk.nextReviewOn && risk.acceptance?.state !== "approved" && risk.acceptance?.state !== "review_due" && (
                        <MetadataListItem label={t("nextReview")}>
                          <DateText value={risk.nextReviewOn} />
                        </MetadataListItem>
                      )}
                      {risk.annexACodes.length > 0 && (
                        <MetadataListItem label={t("annexACodes")}>
                          <Text>
                            {risk.annexACodes.map((code, index) => (
                              <Fragment key={code}>{index > 0 && ", "}<RequirementCode>{code}</RequirementCode></Fragment>
                            ))}
                          </Text>
                        </MetadataListItem>
                      )}
                      {risk.linkedControls.length > 0 && (
                        <MetadataListItem label={t("linkedControls")}>
                          <TightStack>
                            {risk.linkedControls.map((ctrl) => (
                              <Text key={ctrl.controlId}>
                                {t("controlRevision", { title: ctrl.controlTitle, revision: formatCount(ctrl.controlRevision), references: ctrl.annexACitations.length > 0 ? ` · ${ctrl.annexACitations.join(", ")}` : "" })}
                              </Text>
                            ))}
                          </TightStack>
                        </MetadataListItem>
                      )}
                      {risk.treatmentItems.length > 0 && (
                        <MetadataListItem label={t("treatmentPlanItems")}>
                          <TightStack>
                            {risk.treatmentItems.map((item) => (
                              <ItemLines
                                key={item.id}
                                lead={item.title}
                                supporting={(
                                  <InlineFacts>
                                    <InlineFact>
                                      <RegisterLifecycle kind="treatment_item" state={item.status} size="supporting" />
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
                          <RegisterLifecycle
                            kind="risk_acceptance"
                            state={risk.acceptance.state}
                            detail={reviewLabel
                              ? <>{reviewLabel.toLowerCase()} <DateText value={risk.acceptance.reviewOn} /></>
                              : undefined}
                          />
                        );
                        return (
                          <MetadataListItem label={t("riskAcceptance")}>
                            {singleOperator ? (
                              <TightStack>
                                {statusMark}
                                <Text type="supporting" color="secondary">{translate("withoutApprover")}</Text>
                              </TightStack>
                            ) : statusMark}
                          </MetadataListItem>
                        );
                      })()}
                      {risk.acceptance?.withdrawal && (
                        <MetadataListItem label={t("withdrawnBy")}>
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
                        <MetadataListItem label={t("riskOwnerAcceptance")}>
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
