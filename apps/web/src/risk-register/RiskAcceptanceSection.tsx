import { Button } from "@astryxdesign/core/Button";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { useId } from "react";
import type { WorkspaceAccess } from "../api";
import { NO_INDEPENDENT_APPROVER } from "../check-exceptions/approvalMark";
import { useIsNarrow } from "../my-work/useIsNarrow";
import { MemberPerson } from "../people/useMemberPeople";
import { DateText } from "../ui/DateText";
import { LifecycleText } from "../ui/status/LifecycleText";
import { WrittenText } from "../ui/WrittenText";
import AcceptanceDecisionForm from "./AcceptanceDecisionForm";
import AcceptanceProposalForm from "./AcceptanceProposalForm";
import {
  acceptanceOpen, riskAcceptanceReasons, riskReviewDateLabel, riskSingleOperatorText, type RiskAcceptance,
} from "./acceptance";
import type { Risk } from "./transport";
import { useRiskAcceptance, type AcceptanceHost } from "./useRiskAcceptance";

const INDEPENDENT_APPROVER = "Independent approver";

/** The acceptance's facts in one row, then the proposal and decision rationales as written. */
function AcceptanceRecord({ acceptance }: { acceptance: RiskAcceptance }) {
  const { decision } = acceptance;
  const dateLabel = riskReviewDateLabel(acceptance.state);
  return (
    <VStack gap={2}>
      <MetadataList label={{ position: "top" }} orientation="horizontal">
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

/**
 * The acceptance of a risk treated by accepting it: its state and action in the heading row, the newest acceptance's
 * record, and what is still needed while no acceptance is waiting or in force.
 */
export default function RiskAcceptanceSection({ access, risk, host, disabled }: {
  access: WorkspaceAccess;
  risk: Risk;
  host: AcceptanceHost;
  /** Another form of the register is open, or the list is loading. */
  disabled: boolean;
}) {
  const headingId = useId();
  const narrow = useIsNarrow();
  const vm = useRiskAcceptance(access, risk, host);
  const { acceptance } = risk;
  if (risk.treatment?.strategy !== "accept") return null;
  const action = vm.canDecide ? { kind: "decide" as const, label: "Decide acceptance" }
    : vm.canPropose ? { kind: "propose" as const, label: "Propose acceptance" } : undefined;
  const actionButton = action && (
    <Button label={action.label} variant="secondary" width={narrow ? "100%" : undefined}
      isDisabled={disabled || vm.drawer !== undefined} onClick={() => vm.openDrawer(action.kind)} />
  );
  return (
    <VStack as="section" aria-labelledby={headingId} gap={2}>
      <HStack gap={2} justify="between" vAlign="center" wrap="wrap">
        <HStack gap={3} vAlign="center" wrap="wrap">
          <Heading id={headingId} level={3}>Acceptance</Heading>
          {acceptance && <LifecycleText kind="risk_acceptance" state={acceptance.state} />}
        </HStack>
        {!narrow && actionButton}
      </HStack>
      {narrow && actionButton}
      {acceptanceOpen(acceptance) && (
        <Text as="p" color="secondary">An approver must accept this risk, with a date to review it again.</Text>
      )}
      {acceptance && <AcceptanceRecord acceptance={acceptance} />}
      {vm.drawer === "propose" && (
        <AcceptanceProposalForm risk={risk} busy={vm.busy} error={vm.error} serverProblem={vm.serverProblem}
          conflict={vm.conflict} onReload={vm.reload} save={vm.propose} cancel={vm.closeDrawer} />
      )}
      {vm.drawer === "decide" && (
        <AcceptanceDecisionForm notIndependent={vm.notIndependent} busy={vm.busy} error={vm.error}
          approverError={vm.approverError} serverProblem={vm.serverProblem} conflict={vm.conflict}
          onReload={vm.reload} save={vm.decide} cancel={vm.closeDrawer} />
      )}
    </VStack>
  );
}
