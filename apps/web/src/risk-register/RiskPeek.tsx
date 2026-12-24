import { useTranslation } from "react-i18next";
import { formatInlineCount } from "../i18n/policiesRisksChecks";
import { Button } from "@astryxdesign/core/Button";
import { ListItem } from "@astryxdesign/core/List";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { Text } from "@astryxdesign/core/Text";
import { MemberPerson } from "../people/useMemberPeople";
import { DateText } from "../ui/DateText";
import { ContentStack, Facts, InlineFacts, PageFailure, RequirementCode, Rows, TightStack } from "../ui/layout";
import { PeekBlock } from "../ui/overlay/PeekBlock";
import { PeekPanel } from "../ui/overlay/PeekPanel";
import { PeekSkeleton } from "../ui/states/PageSkeleton";
import { WrittenText } from "../ui/WrittenText";
import { RiskRatingFact } from "./RiskRatingFact";
import { isReviewedByAcceptance, RiskReviewDate } from "./RiskReviewDate";
import { riskRecordHref, type RiskList } from "./route";
import { RiskStatusCell, RiskTreatmentCell } from "./riskStatus";
import type { Risk, RiskReviewKind } from "./transport";
import { PeekNotFound } from "../ui/states";

export type RiskPeekStatus = "loading" | "ready" | "missing" | "error";

/**
 * Heavy-record side peek for a risk (DESIGN.md 1.2 & 1.3): summary facts, statement, closure details,
 * treatment plan, scope entries (by name, no raw IDs), one link per record tab, and footer actions.
 */
export default function RiskPeek({
  risk,
  status,
  isOpen,
  disabled,
  canManage,
  searchQuery,
  list,
  focusKey,
  onClose,
  onPrevious,
  onNext,
  hasNavigation,
  onRetry,
  onReassess,
  onCloseRisk,
  onReopenRisk,
  onReview,
}: {
  risk: Risk | undefined;
  status: RiskPeekStatus;
  isOpen: boolean;
  disabled: boolean;
  canManage: boolean;
  /** Not read since the peek dropped its "Record sections" block; kept so existing callers still compile. */
  canReadHistory?: boolean;
  searchQuery?: string;
  list?: RiskList;
  focusKey?: string | null;
  onClose: () => void;
  onPrevious?: () => void;
  onNext?: () => void;
  hasNavigation?: boolean;
  onRetry: () => void;
  onReassess: (risk: Risk) => void;
  onCloseRisk?: (risk: Risk) => void;
  onReopenRisk?: (risk: Risk) => void;
  onReview?: (risk: Risk, kind: RiskReviewKind) => void;
}) {
  const { t } = useTranslation("policies-risks-checks");
  const annexACodes = risk?.annexACodes ?? [];
  const isClosed = Boolean(risk?.closure);
  const headerMenu = risk && canManage && ((!isClosed && onCloseRisk) || (isClosed && onReopenRisk)) ? (
    <MoreMenu
      label={t("risks.moreActions")}
      alignment="end"
      isDisabled={disabled}
      items={isClosed
        ? [{ label: t("risks.reopenRisk"), onClick: () => onReopenRisk?.(risk) }]
        : [
          ...(onReview && risk.review && !isReviewedByAcceptance(risk) ? [
            { label: t("risks.markReviewed"), onClick: () => onReview(risk, "reviewed") },
            { label: t("risks.changeReviewDate"), onClick: () => onReview(risk, "scheduled") },
          ] : []),
          { label: t("risks.closeRisk"), variant: "destructive", onClick: () => onCloseRisk?.(risk) },
        ]}
    />
  ) : undefined;

  return (
    <PeekPanel
      title={risk ? risk.title : t("risks.risk")}
      subtitle={risk ? t("risks.riskRevision", { revision: formatInlineCount(risk.revision) }) : undefined}
      status={risk ? <RiskStatusCell risk={risk} /> : undefined}
      isOpen={isOpen}
      onClose={onClose}
      onPrevious={onPrevious}
      onNext={onNext}
      hasNavigation={hasNavigation}
      headerEndContent={headerMenu}
      focusKey={focusKey}
      footer={risk ? (
        <>
          <Button label={t("risks.openFullRecord")} variant="secondary" href={riskRecordHref(risk.id, undefined, searchQuery, list)} />
          {canManage && !isClosed && (
            <Button id={`peek-reassess-${risk.id}`} label={t("risks.reassess")} variant="primary" isDisabled={disabled} onClick={() => onReassess(risk)} />
          )}
          {canManage && isClosed && onReopenRisk && (
            <Button id={`peek-reopen-${risk.id}`} label={t("risks.reopenRisk")} variant="primary" isDisabled={disabled} onClick={() => onReopenRisk(risk)} />
          )}
        </>
      ) : undefined}
    >
      {!risk ? (
        status === "missing" ? (
          <PeekNotFound title={t("risks.missing")} description={t("risks.missingHint")} />
        ) : status === "error" ? (
          <PageFailure
            kind="load"
            title={t("risks.loadFailed")}
            onRetry={onRetry}
          />
        ) : (
          <PeekSkeleton label={t("risks.loadingRisk")} />
        )
      ) : (
        <>
          <ContentStack>
            {risk.draft && !risk.closure && (
              <Text color="secondary">
                {t("risks.draftHint")}
              </Text>
            )}
            <Facts placement="peek">
              <MetadataListItem label={t("risks.owner")}>
                <MemberPerson person={risk.owner} operator={risk.ownerActive} inline />
              </MetadataListItem>
              <MetadataListItem label={t("risks.inherentRating")}>
                <RiskRatingFact risk={risk} assessment="inherent" />
              </MetadataListItem>
              <MetadataListItem label={t("risks.residualRating")}>
                <RiskRatingFact risk={risk} assessment="residual" />
              </MetadataListItem>
              <MetadataListItem label={t("risks.treatment")}>
                <RiskTreatmentCell risk={risk} />
              </MetadataListItem>
              {risk.review && !isClosed && (
                <MetadataListItem label={t("risks.nextReview")}>
                  <RiskReviewDate risk={risk} />
                </MetadataListItem>
              )}
              {risk.exceptions.length > 0 && (
                <MetadataListItem label={t("risks.checkExceptions")}>
                  <Text hasTabularNumbers>{formatInlineCount(risk.exceptions.length)}</Text>
                </MetadataListItem>
              )}
              <MetadataListItem label={t("risks.updated")}>
                <DateText value={risk.revisedAt} withTime />
              </MetadataListItem>
            </Facts>
            <PeekBlock title={t("risks.riskStatement")}>
              <WrittenText as="p">{risk.riskStatement}</WrittenText>
            </PeekBlock>
          </ContentStack>
          {risk.closure && (
            <PeekBlock title={t("risks.closure")}>
              <ContentStack>
                <Facts placement="peek">
                  <MetadataListItem label={t("risks.closedBy")}>
                    <TightStack>
                      <MemberPerson person={risk.closure.closedBy} inline />
                      <Text type="supporting" color="secondary">
                        <DateText value={risk.closure.closedAt} withTime />
                      </Text>
                    </TightStack>
                  </MetadataListItem>
                </Facts>
                <WrittenText as="p">{risk.closure.reason}</WrittenText>
              </ContentStack>
            </PeekBlock>
          )}
          {risk.treatment && (
            <PeekBlock title={t("risks.treatmentRationale")}>
              <WrittenText as="p">{risk.treatment.rationale}</WrittenText>
            </PeekBlock>
          )}
          {annexACodes.length > 0 && (
            <PeekBlock title={t("risks.annexReferences")}>
              <InlineFacts
                tone="body"
                items={annexACodes.map((code) => <RequirementCode key={code}>{code}</RequirementCode>)}
              />
            </PeekBlock>
          )}
          {risk.scopeEntries.length > 0 && (
            <PeekBlock title={t("risks.scopeEntries")}>
              <Rows aria-label={t("risks.scopeEntries")}>
                {risk.scopeEntries.map((entry) => (
                  <ListItem key={entry.id} label={entry.name} description={t(`risks.scope.${entry.kind}`)} />
                ))}
              </Rows>
            </PeekBlock>
          )}
        </>
      )}
    </PeekPanel>
  );
}
