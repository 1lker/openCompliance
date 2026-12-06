import { AlertDialog } from "@astryxdesign/core/AlertDialog";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import type { WorkspaceAccess } from "../api";
import { NO_INDEPENDENT_APPROVER } from "../check-exceptions/approvalMark";
import { useIsNarrow } from "../my-work/useIsNarrow";
import { MemberPerson } from "../people/useMemberPeople";
import { personInSentence } from "../program-scope/ScopeRecords";
import { ActionRegion } from "../ui/ActionRegion";
import { DateText } from "../ui/DateText";
import { Region } from "../ui/Region";
import { LifecycleText } from "../ui/status/LifecycleText";
import { WrittenText } from "../ui/WrittenText";
import AcceptanceDecisionForm from "./AcceptanceDecisionForm";
import AcceptanceProposalForm from "./AcceptanceProposalForm";
import {
  acceptanceOpen, riskAcceptanceReasons, riskReviewDateLabel, riskSingleOperatorText, type RiskAcceptance,
  type RiskOwnerAcceptance,
} from "./acceptance";
import type { Risk } from "./transport";
import { useRiskAcceptance, type AcceptanceHost } from "./useRiskAcceptance";

const INDEPENDENT_APPROVER = "Independent approver";

/** The acceptance's facts in one row, then the proposal and decision rationales as written. */
function AcceptanceRecord({ acceptance, narrow }: { acceptance: RiskAcceptance; narrow: boolean }) {
  const { decision } = acceptance;
  const dateLabel = riskReviewDateLabel(acceptance.state);
  return (
    <VStack gap={3}>
      <MetadataList
        orientation={narrow ? "vertical" : "horizontal"}
        columns={narrow ? undefined : "multi"}
        label={{ position: "top" }}
      >
        <MetadataListItem label="Reason">{riskAcceptanceReasons[acceptance.reasonCode].label}</MetadataListItem>
        {dateLabel && (
          <MetadataListItem label={dateLabel}><DateText value={acceptance.reviewOn} /></MetadataListItem>
        )}
        <MetadataListItem label="Proposed by">
          <VStack gap={0.5}>
            <MemberPerson person={acceptance.proposedBy} inline />
            <Text type="supporting" color="secondary"><DateText value={acceptance.proposedAt} withTime /></Text>
          </VStack>
        </MetadataListItem>
        {decision && (
          <MetadataListItem label={decision.decision === "approved" ? "Approved by" : "Rejected by"}>
            <VStack gap={0.5}>
              <MemberPerson person={decision.decidedBy} inline
                secondary={decision.singleOperator ? NO_INDEPENDENT_APPROVER : INDEPENDENT_APPROVER} />
              <Text type="supporting" color="secondary"><DateText value={decision.decidedAt} withTime /></Text>
            </VStack>
          </MetadataListItem>
        )}
      </MetadataList>
      {decision?.singleOperator && <Text as="p" type="supporting">{riskSingleOperatorText(acceptance)}</Text>}
      <VStack gap={0.5}>
        <Text type="label">Proposal rationale</Text>
        <WrittenText as="p">{acceptance.reason}</WrittenText>
      </VStack>
      {decision && (
        <VStack gap={0.5}>
          <Text type="label">Decision rationale</Text>
          <WrittenText as="p">{decision.reason}</WrittenText>
        </VStack>
      )}
    </VStack>
  );
}

/** Recorded risk-owner sign-off on the residual risk for the current revision. */
function OwnerAcceptanceRecord({ ownerAcceptance, narrow }: { ownerAcceptance: RiskOwnerAcceptance; narrow: boolean }) {
  return (
    <MetadataList
      orientation={narrow ? "vertical" : "horizontal"}
      columns={narrow ? undefined : "multi"}
      label={{ position: "top" }}
    >
      <MetadataListItem label="Accepted by">
        <MemberPerson person={ownerAcceptance.acceptedBy} inline />
      </MetadataListItem>
      <MetadataListItem label="Accepted at">
        <DateText value={ownerAcceptance.acceptedAt} withTime />
      </MetadataListItem>
      <MetadataListItem label="Revision">
        <Text hasTabularNumbers>Revision {ownerAcceptance.riskRevision}</Text>
      </MetadataListItem>
    </MetadataList>
  );
}

/**
 * Acceptance tab of a risk record page:
 * 1. Residual risk acceptance by the risk owner (ISO/IEC 27001 6.1.3 f).
 * 2. Independent risk acceptance approval (propose and decide with review date).
 */
export default function RiskAcceptanceSection({ access, risk, host, disabled }: {
  access: WorkspaceAccess;
  risk: Risk;
  host: AcceptanceHost;
  /** Another form of the register is open, or the list is loading. */
  disabled: boolean;
}) {
  const narrow = useIsNarrow();
  const vm = useRiskAcceptance(access, risk, host);
  const { acceptance } = risk;
  if (risk.treatment?.strategy !== "accept") {
    return (
      <Region title="Acceptance">
        <EmptyState isCompact headingLevel={3} title="Acceptance applies to accepted risks"
          description="Reassess this risk with an Accept treatment strategy to record acceptance." />
      </Region>
    );
  }
  const action = vm.canDecide ? { kind: "decide" as const, label: "Decide acceptance" }
    : vm.canPropose ? { kind: "propose" as const, label: "Propose acceptance" } : undefined;
  const actionButton = action && (
    <Button label={action.label} variant="secondary" width={narrow ? "100%" : undefined}
      isDisabled={disabled || vm.drawer !== undefined || vm.ownerBusy} onClick={() => vm.openDrawer(action.kind)} />
  );
  const ownerActionButton = vm.canAcceptResidual && (
    <Button label="Accept residual risk" variant="secondary" width={narrow ? "100%" : undefined}
      isDisabled={disabled || vm.drawer !== undefined || vm.ownerBusy} onClick={vm.openOwnerConfirm} />
  );
  const ownerName = personInSentence(risk.owner ?? risk.ownerMemberId, risk.ownerActive);

  return (
    <VStack gap={5}>
      <ActionRegion
        title="Residual risk acceptance"
        description="Owner sign-off on the residual risk for this revision."
        actions={ownerActionButton || undefined}
      >
        {vm.ownerAcceptance ? (
          <OwnerAcceptanceRecord ownerAcceptance={vm.ownerAcceptance} narrow={narrow} />
        ) : vm.isOwner ? (
          <Text as="p" color="secondary">
            Accept the residual risk for revision {risk.revision} to record your owner sign-off.
          </Text>
        ) : (
          <Text as="p" color="secondary">
            Only the risk owner ({ownerName}) can accept the residual risk for revision {risk.revision}.
          </Text>
        )}
      </ActionRegion>

      <ActionRegion
        title="Acceptance"
        description="Independent governance approval with a review date."
        actions={actionButton}
      >
        {acceptance && <LifecycleText kind="risk_acceptance" state={acceptance.state} />}
        {acceptanceOpen(acceptance) && (
          <Text as="p" color="secondary">An independent approver must approve this risk, with a date to review it again.</Text>
        )}
        {acceptance && <AcceptanceRecord acceptance={acceptance} narrow={narrow} />}
      </ActionRegion>

      {vm.drawer === "propose" && (
        <AcceptanceProposalForm risk={risk} busy={vm.busy} error={vm.error} serverProblem={vm.serverProblem}
          conflict={vm.conflict} onReload={vm.reload} save={vm.propose} cancel={vm.closeDrawer} />
      )}
      {vm.drawer === "decide" && (
        <AcceptanceDecisionForm notIndependent={vm.notIndependent} busy={vm.busy} error={vm.error}
          approverError={vm.approverError} serverProblem={vm.serverProblem} conflict={vm.conflict}
          onReload={vm.reload} save={vm.decide} cancel={vm.closeDrawer} />
      )}
      {vm.ownerConfirmOpen && (
        <AlertDialog
          isOpen
          onOpenChange={(open) => { if (!open && !vm.ownerBusy) vm.closeOwnerConfirm(); }}
          title="Accept residual risk?"
          description={vm.ownerConflict
            ? [vm.ownerError, vm.ownerConflict].filter(Boolean).join(" ")
            : [
              vm.ownerError,
              `Records your acceptance as risk owner on revision ${risk.revision} of ${risk.title}.`,
            ].filter(Boolean).join(" ")}
          actionLabel={vm.ownerConflict ? "Reload risk" : vm.ownerError ? "Retry" : "Accept residual risk"}
          cancelLabel="Cancel"
          isActionLoading={vm.ownerBusy}
          onAction={vm.ownerConflict ? vm.reloadOwner : vm.acceptResidual}
        />
      )}
    </VStack>
  );
}
