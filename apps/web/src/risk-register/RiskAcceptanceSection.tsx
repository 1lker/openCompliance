import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import type { WorkspaceAccess } from "../api";
import { NO_INDEPENDENT_APPROVER } from "../check-exceptions/approvalMark";
import { MemberPerson } from "../people/useMemberPeople";
import { personInSentence } from "../program-scope/ScopeRecords";
import { DateText } from "../ui/DateText";
import { ContentStack, Facts, Region, TightStack } from "../ui/layout";
import { ConfirmDialog } from "../ui/overlay/Dialogs";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { WrittenText } from "../ui/WrittenText";
import { reachesSection } from "../workspace-session/capabilities";
import AcceptanceDecisionForm from "./AcceptanceDecisionForm";
import AcceptanceProposalForm from "./AcceptanceProposalForm";
import {
  riskAcceptanceReasons, riskReviewDateLabel, type RiskAcceptance,
  type RiskOwnerAcceptance,
} from "./acceptance";
import type { Risk } from "./transport";
import { useRiskAcceptance, type AcceptanceHost } from "./useRiskAcceptance";

const INDEPENDENT_APPROVER = "Independent approver";

/** The acceptance's facts in a multi-column strip, then the proposal and decision rationales as written. */
function AcceptanceRecord({ acceptance }: { acceptance: RiskAcceptance }) {
  const { decision, withdrawal } = acceptance;
  const dateLabel = riskReviewDateLabel(acceptance.state);
  return (
    <ContentStack>
      <Facts placement="page">
        <MetadataListItem label="Reason">{riskAcceptanceReasons[acceptance.reasonCode].label}</MetadataListItem>
        {dateLabel && (
          <MetadataListItem label={dateLabel}><DateText value={acceptance.reviewOn} /></MetadataListItem>
        )}
        <MetadataListItem label="Proposed by">
          <TightStack>
            <MemberPerson person={acceptance.proposedBy} inline />
            <Text type="supporting" color="secondary"><DateText value={acceptance.proposedAt} withTime /></Text>
          </TightStack>
        </MetadataListItem>
        {decision && (
          <MetadataListItem label={decision.decision === "approved" ? "Approved by" : "Rejected by"}>
            <TightStack>
              <MemberPerson person={decision.decidedBy} inline
                secondary={decision.singleOperator ? NO_INDEPENDENT_APPROVER : INDEPENDENT_APPROVER} />
              <Text type="supporting" color="secondary"><DateText value={decision.decidedAt} withTime /></Text>
            </TightStack>
          </MetadataListItem>
        )}
        {withdrawal && (
          <MetadataListItem label="Withdrawn by">
            <TightStack>
              <MemberPerson person={withdrawal.withdrawnBy} inline />
              <Text type="supporting" color="secondary"><DateText value={withdrawal.withdrawnAt} withTime /></Text>
            </TightStack>
          </MetadataListItem>
        )}
      </Facts>
      <TightStack>
        <Text type="label">Proposal rationale</Text>
        <WrittenText as="p">{acceptance.reason}</WrittenText>
      </TightStack>
      {decision && (
        <TightStack>
          <Text type="label">Decision rationale</Text>
          <WrittenText as="p">{decision.reason}</WrittenText>
        </TightStack>
      )}
    </ContentStack>
  );
}

/** Recorded risk-owner sign-off on the residual risk for the current revision. */
function OwnerAcceptanceRecord({ ownerAcceptance }: { ownerAcceptance: RiskOwnerAcceptance }) {
  return (
    <Facts placement="page">
      <MetadataListItem label="Signed off by">
        <TightStack>
          <MemberPerson person={ownerAcceptance.acceptedBy} inline />
          <Text type="supporting" color="secondary"><DateText value={ownerAcceptance.acceptedAt} withTime /></Text>
        </TightStack>
      </MetadataListItem>
      <MetadataListItem label="Revision">
        <Text hasTabularNumbers>Revision {ownerAcceptance.riskRevision}</Text>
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
  const vm = useRiskAcceptance(access, risk, host);
  const isClosed = Boolean(risk.closure);
  const canManage = reachesSection(access, "manageRisks") && !isClosed;
  const { acceptance } = risk;
  if (risk.treatment?.strategy !== "accept") {
    return (
      <Region title="Acceptance">
        <EmptyState isCompact headingLevel={3} title="Acceptance applies to accepted risks"
          description={isClosed
            ? "This risk is closed and does not use an Accept treatment strategy."
            : canManage
              ? "Reassess this risk with an Accept treatment strategy to record acceptance."
              : "This risk is not currently using an Accept treatment strategy."} />
      </Region>
    );
  }

  const controlsDisabled = disabled || vm.drawer !== undefined || vm.ownerBusy || vm.withdrawBusy;
  const combinedOwnerAndProposal = vm.canAcceptResidual && vm.canPropose;
  const ownerActionButton = vm.canAcceptResidual && !combinedOwnerAndProposal ? (
    <Button label="Accept residual risk" variant="secondary"
      isDisabled={controlsDisabled} onClick={vm.openOwnerConfirm} />
  ) : undefined;

  const governanceActions = vm.canDecide || vm.canWithdraw ? (
    <>
      {vm.canWithdraw && (
        <Button label="Withdraw proposal" variant="secondary"
          isDisabled={controlsDisabled} onClick={vm.openWithdrawConfirm} />
      )}
      {vm.canDecide && (
        <Button label="Decide acceptance" variant="secondary"
          isDisabled={controlsDisabled} onClick={() => vm.openDrawer("decide")} />
      )}
    </>
  ) : vm.canPropose ? (
    <Button label="Propose acceptance" variant="secondary"
      isDisabled={controlsDisabled} onClick={() => vm.openDrawer("propose")} />
  ) : undefined;

  const ownerName = personInSentence(risk.owner ?? risk.ownerMemberId, risk.ownerActive);

  return (
    <>
      <Region
        title="Residual risk acceptance"
        actions={ownerActionButton}
      >
        <ContentStack>
          <TightStack>
            <Text type="label">Treatment rationale</Text>
            <WrittenText as="p">{risk.treatment.rationale}</WrittenText>
          </TightStack>
          {vm.ownerAcceptance ? (
            <OwnerAcceptanceRecord ownerAcceptance={vm.ownerAcceptance} />
          ) : !vm.isOwner ? (
            <Text as="p" color="secondary">
              Only the risk owner ({ownerName}) can accept the residual risk for revision {risk.revision}.
            </Text>
          ) : null}
        </ContentStack>
        <ConfirmDialog
          isOpen={vm.ownerConfirmOpen}
          onClose={() => { if (!vm.ownerBusy) vm.closeOwnerConfirm(); }}
          title="Accept residual risk?"
          description={vm.ownerConflict
            ? vm.ownerConflict
            : `Records your acceptance as risk owner on revision ${risk.revision} of ${risk.title}.`}
          error={vm.ownerError || undefined}
          actionLabel={vm.ownerConflict ? "Reload risk" : vm.ownerError ? "Retry" : "Accept residual risk"}
          actionVariant="primary"
          cancelLabel="Cancel"
          isBusy={vm.ownerBusy}
          onConfirm={vm.ownerConflict ? vm.reloadOwner : vm.acceptResidual}
        />
      </Region>

      {(acceptance !== null || governanceActions !== undefined) && (
        <Region
          title="Acceptance"
          actions={governanceActions}
        >
          {acceptance ? (
            <AcceptanceRecord acceptance={acceptance} />
          ) : (
            <EmptyState
              isCompact
              headingLevel={3}
              title="No acceptance proposed"
              description={combinedOwnerAndProposal
                ? "Record your owner sign-off and propose an acceptance for an independent approver."
                : "An independent approver must approve this risk, with a review date."}
            />
          )}
          <ConfirmDialog
            isOpen={vm.withdrawConfirmOpen}
            onClose={() => { if (!vm.withdrawBusy) vm.closeWithdrawConfirm(); }}
            title="Withdraw acceptance proposal?"
            description={vm.withdrawConflict
              ? vm.withdrawConflict
              : "Removes this pending proposal from approvers' queues. You can propose a new acceptance afterwards."}
            error={vm.withdrawError || undefined}
            actionLabel={vm.withdrawConflict ? "Reload risk" : vm.withdrawError ? "Retry" : "Withdraw proposal"}
            actionVariant="primary"
            cancelLabel="Cancel"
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
      <OverlayPresence value={vm.drawer === "decide"}>
        <AcceptanceDecisionForm notIndependent={vm.notIndependent} busy={vm.busy} error={vm.error}
          approverError={vm.approverError} serverProblem={vm.serverProblem} conflict={vm.conflict}
          onReload={vm.reload} save={vm.decide} cancel={vm.closeDrawer} />
      </OverlayPresence>
    </>
  );
}
