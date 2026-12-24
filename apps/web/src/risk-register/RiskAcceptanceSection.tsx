import { useTranslation } from "react-i18next";
import { formatInlineCount } from "../i18n/policiesRisksChecks";
import { Button } from "@astryxdesign/core/Button";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import type { WorkspaceAccess } from "../api";
import { MemberPerson } from "../people/useMemberPeople";
import { personInSentence } from "../program-scope/ScopeRecords";
import { DateText } from "../ui/DateText";
import { ContentStack, EmptyState, Facts, Region, TightStack } from "../ui/layout";
import { ConfirmDialog } from "../ui/overlay/Dialogs";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { WrittenText } from "../ui/WrittenText";
import AcceptanceDecisionForm from "./AcceptanceDecisionForm";
import AcceptanceProposalForm from "./AcceptanceProposalForm";
import {
  riskAcceptanceReasons, riskReviewDateLabel, type RiskAcceptance,
  type RiskOwnerAcceptance,
} from "./acceptance";
import type { Risk } from "./transport";
import { useRiskAcceptance, type AcceptanceHost } from "./useRiskAcceptance";

/** The acceptance's facts in a multi-column strip, then the proposal and decision rationales as written. */
function AcceptanceRecord({ acceptance }: { acceptance: RiskAcceptance }) {
  const { t } = useTranslation("policies-risks-checks");
  const { decision, withdrawal } = acceptance;
  const dateLabel = riskReviewDateLabel(acceptance.state);
  return (
    <ContentStack>
      <Facts placement="page">
        <MetadataListItem label={t("risks.reason")}>{riskAcceptanceReasons[acceptance.reasonCode].label}</MetadataListItem>
        {dateLabel && (
          <MetadataListItem label={dateLabel}><DateText value={acceptance.reviewOn} /></MetadataListItem>
        )}
        <MetadataListItem label={t("risks.proposedBy")}>
          <TightStack>
            <MemberPerson person={acceptance.proposedBy} inline />
            <Text type="supporting" color="secondary"><DateText value={acceptance.proposedAt} withTime /></Text>
          </TightStack>
        </MetadataListItem>
        {decision && (
          <MetadataListItem label={decision.decision === "approved" ? t("risks.approvedBy") : t("risks.rejectedBy")}>
            <TightStack>
              <MemberPerson person={decision.decidedBy} inline
                secondary={decision.singleOperator ? t("exceptions.noIndependentApprover") : t("risks.independentApprover")} />
              <Text type="supporting" color="secondary"><DateText value={decision.decidedAt} withTime /></Text>
            </TightStack>
          </MetadataListItem>
        )}
        {withdrawal && (
          <MetadataListItem label={t("risks.withdrawnBy")}>
            <TightStack>
              <MemberPerson person={withdrawal.withdrawnBy} inline />
              <Text type="supporting" color="secondary"><DateText value={withdrawal.withdrawnAt} withTime /></Text>
            </TightStack>
          </MetadataListItem>
        )}
      </Facts>
      <TightStack>
        <Text color="secondary">{t("risks.proposalRationale")}</Text>
        <WrittenText as="p">{acceptance.reason}</WrittenText>
      </TightStack>
      {decision && (
        <TightStack>
          <Text color="secondary">{t("risks.decisionRationale")}</Text>
          <WrittenText as="p">{decision.reason}</WrittenText>
        </TightStack>
      )}
    </ContentStack>
  );
}

/** Recorded risk-owner sign-off on the residual risk for the current revision. */
function OwnerAcceptanceRecord({ ownerAcceptance }: { ownerAcceptance: RiskOwnerAcceptance }) {
  const { t } = useTranslation("policies-risks-checks");
  return (
    <Facts placement="page">
      <MetadataListItem label={t("risks.signedOffBy")}>
        <TightStack>
          <MemberPerson person={ownerAcceptance.acceptedBy} inline />
          <Text type="supporting" color="secondary"><DateText value={ownerAcceptance.acceptedAt} withTime /></Text>
        </TightStack>
      </MetadataListItem>
      <MetadataListItem label={t("risks.revision")}>
        <Text hasTabularNumbers>{t("risks.revisionNumber", { revision: formatInlineCount(ownerAcceptance.riskRevision) })}</Text>
      </MetadataListItem>
    </Facts>
  );
}

/**
 * Acceptance tab of a risk record page:
 * 1. Residual risk acceptance by the risk owner (ISO/IEC 27001 6.1.3 f).
 * 2. Independent risk acceptance approval (propose, withdraw, and decide with review date).
 */
export default function RiskAcceptanceSection({ access, risk, host, disabled }: {
  access: WorkspaceAccess;
  risk: Risk;
  host: AcceptanceHost;
  /** Another form of the register is open, or the list is loading. */
  disabled: boolean;
}) {
  const { t } = useTranslation("policies-risks-checks");
  const vm = useRiskAcceptance(access, risk, host);
  const { acceptance } = risk;
  // The Acceptance tab exists only for an Accept treatment (RiskRecordPage), so this guard narrows the type.
  if (risk.treatment?.strategy !== "accept") return null;

  const controlsDisabled = disabled || vm.drawer !== undefined || vm.ownerBusy || vm.withdrawBusy;
  const combinedOwnerAndProposal = vm.canAcceptResidual && vm.canPropose;
  const ownerActionButton = vm.canAcceptResidual && !combinedOwnerAndProposal ? (
    <Button label={t("risks.acceptResidual")} variant="secondary"
      isDisabled={controlsDisabled} onClick={vm.openOwnerConfirm} />
  ) : undefined;

  const governanceActions = vm.canDecide || vm.canWithdraw ? (
    <>
      {vm.canWithdraw && (
        <Button label={t("risks.withdraw")} variant="secondary"
          isDisabled={controlsDisabled} onClick={vm.openWithdrawConfirm} />
      )}
      {vm.canDecide && (
        <Button label={t("risks.decideAcceptance")} variant="secondary"
          isDisabled={controlsDisabled} onClick={() => vm.openDrawer("decide")} />
      )}
    </>
  ) : vm.canPropose ? (
    <Button label={t("risks.proposeAcceptance")} variant="secondary"
      isDisabled={controlsDisabled} onClick={() => vm.openDrawer("propose")} />
  ) : undefined;

  const ownerName = personInSentence(risk.owner ?? risk.ownerMemberId, risk.ownerActive);

  return (
    <>
      <Region
        title={t("risks.residualAcceptance")}
        actions={ownerActionButton}
      >
        <ContentStack>
          <TightStack>
            <Text color="secondary">{t("risks.treatmentRationale")}</Text>
            <WrittenText as="p">{risk.treatment.rationale}</WrittenText>
          </TightStack>
          {vm.ownerAcceptance ? (
            <OwnerAcceptanceRecord ownerAcceptance={vm.ownerAcceptance} />
          ) : !vm.isOwner ? (
            <Text as="p" color="secondary">
              {t("risks.onlyOwnerMayAccept", { owner: ownerName, revision: formatInlineCount(risk.revision) })}
            </Text>
          ) : null}
        </ContentStack>
        <ConfirmDialog
          isOpen={vm.ownerConfirmOpen}
          onClose={() => { if (!vm.ownerBusy) vm.closeOwnerConfirm(); }}
          title={t("risks.acceptResidualQuestion")}
          description={vm.ownerConflict
            ? vm.ownerConflict
            : t("risks.acceptAsOwner", { revision: formatInlineCount(risk.revision), title: risk.title })}
          error={vm.ownerError || undefined}
          actionLabel={vm.ownerConflict ? t("risks.reload") : vm.ownerError ? t("risks.retry") : t("risks.acceptResidual")}
          actionVariant="primary"
          cancelLabel={t("risks.cancel")}
          isBusy={vm.ownerBusy}
          onConfirm={vm.ownerConflict ? vm.reloadOwner : vm.acceptResidual}
        />
      </Region>

      {(acceptance !== null || governanceActions !== undefined) && (
        <Region
          title={t("risks.acceptance")}
          actions={governanceActions}
        >
          {acceptance ? (
            <AcceptanceRecord acceptance={acceptance} />
          ) : (
            <EmptyState
              variant="first-use"
              placement="region"
              hint={combinedOwnerAndProposal
                ? t("risks.signAndProposeEmpty")
                : t("risks.independentApprovalRequired")}
            >
              {t("risks.noProposal")}
            </EmptyState>
          )}
          <ConfirmDialog
            isOpen={vm.withdrawConfirmOpen}
            onClose={() => { if (!vm.withdrawBusy) vm.closeWithdrawConfirm(); }}
            title={t("risks.withdrawQuestion")}
            description={vm.withdrawConflict
              ? vm.withdrawConflict
              : t("risks.withdrawEffect")}
            error={vm.withdrawError || undefined}
            actionLabel={vm.withdrawConflict ? t("risks.reload") : vm.withdrawError ? t("risks.retry") : t("risks.withdraw")}
            actionVariant="primary"
            cancelLabel={t("risks.cancel")}
            isBusy={vm.withdrawBusy}
            onConfirm={vm.withdrawConflict ? vm.reloadWithdraw : vm.withdraw}
          />
        </Region>
      )}
      <OverlayPresence value={vm.drawer === "propose"}>
        <AcceptanceProposalForm risk={risk} canAcceptResidual={vm.canAcceptResidual} busy={vm.busy} error={vm.error}
          serverProblem={vm.serverProblem} conflict={vm.conflict} onReload={vm.reload} save={vm.propose}
          cancel={vm.closeDrawer} />
      </OverlayPresence>
      <OverlayPresence value={acceptance !== null && vm.drawer === "decide" ? acceptance : null}>
        {(proposal) => <AcceptanceDecisionForm proposal={proposal} notIndependent={vm.notIndependent} busy={vm.busy} error={vm.error}
          approverError={vm.approverError} serverProblem={vm.serverProblem} conflict={vm.conflict}
          onReload={vm.reload} save={vm.decide} cancel={vm.closeDrawer} />}
      </OverlayPresence>
    </>
  );
}
