import { Heading } from "@astryxdesign/core/Heading";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { NO_INDEPENDENT_APPROVER } from "../check-exceptions/approvalMark";
import { MemberPerson } from "../people/useMemberPeople";
import {
  riskAcceptanceReasons, riskReviewDateLabel, type RiskAcceptance, type RiskOwnerAcceptance,
} from "../risk-register/acceptance";
import { riskLevels, treatmentStrategies } from "../risk-register/transport";
import { DateText } from "../ui/DateText";
import { ContentStack, DividerRows, Facts, InlineFacts, TightStack } from "../ui/layout";
import { type PersonRecord, UNKNOWN_MEMBER_LABEL } from "../ui/Person";
import { personName } from "../ui/personName";
import { Region } from "../ui/Region";
import { LifecycleText } from "../ui/status/LifecycleText";
import { WrittenText } from "../ui/WrittenText";
import type { SelectedRisk } from "./types";

const named = (person: PersonRecord | undefined) => <bdi>{person ? personName(person) : UNKNOWN_MEMBER_LABEL}</bdi>;

/** The state of the risk's acceptance, with the date its review falls on while that date still means something. */
function AcceptanceState({ acceptance, ownerAcceptance }: {
  acceptance: RiskAcceptance | null;
  ownerAcceptance: RiskOwnerAcceptance | null;
}) {
  if (acceptance === null) {
    if (ownerAcceptance !== null) {
      return <LifecycleText kind="risk_acceptance" state="approved" detail="owner sign-off" />;
    }
    return <Text color="secondary">No acceptance recorded</Text>;
  }
  const dateLabel = riskReviewDateLabel(acceptance.state);
  const detail = dateLabel ? <>{dateLabel} <DateText value={acceptance.reviewOn} /></> : undefined;
  return <LifecycleText kind="risk_acceptance" state={acceptance.state} detail={detail} />;
}

function OwnerAcceptance({ ownerAcceptance }: { ownerAcceptance: RiskOwnerAcceptance }) {
  return (
    <TightStack>
      <Text type="label">Residual risk acceptance</Text>
      <InlineFacts
        items={[
          named(ownerAcceptance.acceptedBy),
          <DateText value={ownerAcceptance.acceptedAt} withTime />,
          "Risk owner",
        ]}
      />
    </TightStack>
  );
}

function Acceptance({ acceptance }: { acceptance: RiskAcceptance }) {
  const { decision, withdrawal } = acceptance;
  return (
    <ContentStack>
      <TightStack>
        <Text type="label">Proposal</Text>
        <InlineFacts
          items={[
            named(acceptance.proposedBy),
            <DateText value={acceptance.proposedAt} withTime />,
          ]}
        />
        <WrittenText as="p"><bdi>{acceptance.reason}</bdi></WrittenText>
      </TightStack>
      {decision && (
        <TightStack>
          <Text type="label">{decision.decision === "approved" ? "Decision: Approved" : "Decision: Rejected"}</Text>
          <InlineFacts
            items={[
              named(decision.decidedBy),
              <DateText value={decision.decidedAt} withTime />,
              decision.singleOperator ? NO_INDEPENDENT_APPROVER : "Independent approver",
            ]}
          />
          <WrittenText as="p"><bdi>{decision.reason}</bdi></WrittenText>
        </TightStack>
      )}
      {withdrawal && (
        <TightStack>
          <Text type="label">Withdrawn</Text>
          <InlineFacts
            items={[
              named(withdrawal.withdrawnBy),
              <DateText value={withdrawal.withdrawnAt} withTime />,
            ]}
          />
        </TightStack>
      )}
    </ContentStack>
  );
}

function PinnedRisk({ risk }: { risk: SelectedRisk }) {
  const { acceptance, ownerAcceptance } = risk;
  const headingId = `pinned-risk-${risk.id}-heading`;
  return (
    <ContentStack>
      <TightStack>
        <Heading level={3} id={headingId}><bdi>{risk.title}</bdi></Heading>
        <AcceptanceState acceptance={acceptance} ownerAcceptance={ownerAcceptance} />
      </TightStack>
      <Facts placement="page">
        <MetadataListItem label="Owner"><MemberPerson person={risk.owner} /></MetadataListItem>
        <MetadataListItem label="Likelihood">{risk.likelihood ? riskLevels[risk.likelihood] : "Not assessed"}</MetadataListItem>
        <MetadataListItem label="Impact">{risk.impact ? riskLevels[risk.impact] : "Not assessed"}</MetadataListItem>
        {acceptance ? (
          <MetadataListItem label="Reason">{riskAcceptanceReasons[acceptance.reasonCode].label}</MetadataListItem>
        ) : (
          <MetadataListItem label="Treatment">{risk.treatment ? treatmentStrategies[risk.treatment.strategy] : "Not set"}</MetadataListItem>
        )}
      </Facts>
      {ownerAcceptance && <OwnerAcceptance ownerAcceptance={ownerAcceptance} />}
      {acceptance && <Acceptance acceptance={acceptance} />}
    </ContentStack>
  );
}

/**
 * The risks the engagement selected, each with the acceptance it holds, read-only for the operator and for the
 * engagement's reviewer. Any risk of the register can be selected, so a risk may hold no acceptance and the
 * section is "Risks", not "Accepted risks". The auditor records their own disposition elsewhere.
 */
export default function PinnedRisks({ items, headingLevel = 2 }: {
  items: readonly SelectedRisk[];
  headingLevel?: 2 | 3;
}) {
  return (
    <Region
      title={`Risks (${items.length})`}
      headingId="pinned-risks-heading"
      level={headingLevel}
      description="Risks from the risk register at the revision the engagement holds, each with the acceptance it holds."
    >
      <DividerRows aria-label="Selected risks">
        {items.map((risk) => <PinnedRisk key={risk.id} risk={risk} />)}
      </DividerRows>
    </Region>
  );
}
