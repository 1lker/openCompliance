import { Divider } from "@astryxdesign/core/Divider";
import { Heading } from "@astryxdesign/core/Heading";
import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { NO_INDEPENDENT_APPROVER } from "../check-exceptions/approvalMark";
import { useIsNarrow } from "../my-work/useIsNarrow";
import { MemberPerson } from "../people/useMemberPeople";
import { riskAcceptanceReasons, riskReviewDateLabel, type RiskAcceptance } from "../risk-register/acceptance";
import { riskLevels, treatmentStrategies } from "../risk-register/transport";
import { DateText } from "../ui/DateText";
import { Fact } from "../ui/Fact";
import { type PersonRecord, UNKNOWN_MEMBER_LABEL } from "../ui/Person";
import { personName } from "../ui/personName";
import { Region } from "../ui/Region";
import { LifecycleText } from "../ui/status/LifecycleText";
import { WrittenText } from "../ui/WrittenText";
import type { SelectedRisk } from "./types";

const named = (person: PersonRecord | undefined) => <bdi>{person ? personName(person) : UNKNOWN_MEMBER_LABEL}</bdi>;

/** The state of the risk's acceptance, with the date its review falls on while that date still means something. */
function AcceptanceState({ acceptance }: { acceptance: RiskAcceptance | null }) {
  if (acceptance === null) return <Text color="secondary">No acceptance recorded</Text>;
  const dateLabel = riskReviewDateLabel(acceptance.state);
  const detail = dateLabel ? <>{dateLabel} <DateText value={acceptance.reviewOn} /></> : undefined;
  return <LifecycleText kind="risk_acceptance" state={acceptance.state} detail={detail} />;
}

function Acceptance({ acceptance }: { acceptance: RiskAcceptance }) {
  const { decision } = acceptance;
  return (
    <VStack gap={3}>
      <VStack gap={1}>
        <Text type="label">Proposal</Text>
        <Text type="supporting" color="secondary" className="oc-facts-line">
          <Fact>{named(acceptance.proposedBy)}</Fact>
          <Fact><DateText value={acceptance.proposedAt} withTime /></Fact>
        </Text>
        <WrittenText as="p"><bdi>{acceptance.reason}</bdi></WrittenText>
      </VStack>
      {decision && (
        <VStack gap={1}>
          <Text type="label">{decision.decision === "approved" ? "Decision: Approved" : "Decision: Rejected"}</Text>
          <Text type="supporting" color="secondary" className="oc-facts-line">
            <Fact>{named(decision.decidedBy)}</Fact>
            <Fact><DateText value={decision.decidedAt} withTime /></Fact>
            <Fact>{decision.singleOperator ? NO_INDEPENDENT_APPROVER : "Independent approver"}</Fact>
          </Text>
          <WrittenText as="p"><bdi>{decision.reason}</bdi></WrittenText>
        </VStack>
      )}
    </VStack>
  );
}

function PinnedRisk({ risk, separated, narrow }: { risk: SelectedRisk; separated: boolean; narrow: boolean }) {
  const { acceptance } = risk;
  const headingId = `pinned-risk-${risk.id}-heading`;
  return (
    <VStack as="li" gap={3}>
      {separated && <Divider />}
      <VStack gap={1}>
        <Heading level={3} id={headingId}><bdi>{risk.title}</bdi></Heading>
        <AcceptanceState acceptance={acceptance} />
      </VStack>
      <MetadataList label={{ position: "top" }} orientation={narrow ? "vertical" : "horizontal"}>
        <MetadataListItem label="Owner"><MemberPerson person={risk.owner} /></MetadataListItem>
        <MetadataListItem label="Likelihood">{risk.likelihood ? riskLevels[risk.likelihood] : "Not assessed"}</MetadataListItem>
        <MetadataListItem label="Impact">{risk.impact ? riskLevels[risk.impact] : "Not assessed"}</MetadataListItem>
        {acceptance ? (
          <MetadataListItem label="Reason">{riskAcceptanceReasons[acceptance.reasonCode].label}</MetadataListItem>
        ) : (
          <MetadataListItem label="Treatment">{risk.treatment ? treatmentStrategies[risk.treatment.strategy] : "Not set"}</MetadataListItem>
        )}
      </MetadataList>
      {acceptance && <Acceptance acceptance={acceptance} />}
    </VStack>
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
  const narrow = useIsNarrow();
  return (
    <Region
      title={`Risks (${items.length})`}
      headingId="pinned-risks-heading"
      level={headingLevel}
      description="Risks from the risk register at the revision the engagement holds, each with the acceptance it holds."
    >
      <VStack as="ul" gap={4} aria-label="Selected risks">
        {items.map((risk, index) => <PinnedRisk key={risk.id} risk={risk} separated={index > 0} narrow={narrow} />)}
      </VStack>
    </Region>
  );
}
