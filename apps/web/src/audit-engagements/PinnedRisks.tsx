import { Heading } from "@astryxdesign/core/Heading";
import { List, ListItem } from "@astryxdesign/core/List";
import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { NO_INDEPENDENT_APPROVER } from "../check-exceptions/approvalMark";
import { MemberPerson } from "../people/useMemberPeople";
import { riskAcceptanceReasons, riskAcceptanceStateLabels, type RiskAcceptance, type RiskAcceptanceState } from "../risk-register/acceptance";
import { riskLevels, treatmentStrategies } from "../risk-register/transport";
import { DateText } from "../ui/DateText";
import { Fact } from "../ui/Fact";
import { type PersonRecord, UNKNOWN_MEMBER_LABEL } from "../ui/Person";
import { personName } from "../ui/personName";
import { StatusMark, type StatusForm } from "../ui/status/StatusMark";
import { WrittenText } from "../ui/WrittenText";
import type { SelectedRisk } from "./types";

const named = (person: PersonRecord | undefined) => <bdi>{person ? personName(person) : UNKNOWN_MEMBER_LABEL}</bdi>;

/** How each state of an acceptance reads: waiting on an approver is in progress, a review that is due asks to be read. */
const stateForms: Record<RiskAcceptanceState, Extract<StatusForm, "done" | "progress" | "attention" | "plain">> = {
  pending: "progress",
  approved: "done",
  review_due: "attention",
  rejected: "plain",
  superseded: "plain",
};

/** The state of the risk's acceptance, with the date its review falls on while that date still means something. */
function AcceptanceState({ acceptance }: { acceptance: RiskAcceptance | null }) {
  if (acceptance === null) return <StatusMark form="plain" label="No acceptance recorded" />;
  const label = riskAcceptanceStateLabels[acceptance.state];
  const form = stateForms[acceptance.state];
  const detail = acceptance.state === "review_due"
    ? <>Review was due <DateText value={acceptance.reviewOn} /></>
    : acceptance.state === "pending" || acceptance.state === "approved"
      ? <>Review on <DateText value={acceptance.reviewOn} /></>
      : undefined;
  return form === "plain"
    ? <StatusMark form="plain" label={label} detail={detail} />
    : <StatusMark form={form} label={label} detail={detail} />;
}

function Acceptance({ acceptance }: { acceptance: RiskAcceptance }) {
  const { decision } = acceptance;
  return (
    <List hasDividers edge="flush">
      <ListItem label={<Text type="label">Proposal</Text>} description={(
        <VStack as="span" gap={1}>
          <Text type="supporting" color="secondary" className="oc-facts-line">
            <Fact>{named(acceptance.proposedBy)}</Fact>
            <Fact><DateText value={acceptance.proposedAt} withTime /></Fact>
          </Text>
          <WrittenText><bdi>{acceptance.reason}</bdi></WrittenText>
        </VStack>
      )} />
      {decision && (
        <ListItem label={<Text type="label">Decision</Text>} description={(
          <VStack as="span" gap={1}>
            <Text type="supporting" color="secondary" className="oc-facts-line">
              <Fact>{named(decision.decidedBy)}</Fact>
              <Fact><DateText value={decision.decidedAt} withTime /></Fact>
              <Fact>{decision.singleOperator ? NO_INDEPENDENT_APPROVER : "Independent approver"}</Fact>
            </Text>
            <WrittenText><bdi>{decision.reason}</bdi></WrittenText>
          </VStack>
        )} />
      )}
    </List>
  );
}

function PinnedRisk({ risk }: { risk: SelectedRisk }) {
  const { acceptance } = risk;
  const headingId = `pinned-risk-${risk.id}-heading`;
  return (
    <VStack as="li" gap={3}>
      <VStack gap={1}>
        <Heading level={4} id={headingId}><bdi>{risk.title}</bdi></Heading>
        <AcceptanceState acceptance={acceptance} />
      </VStack>
      <MetadataList label={{ position: "top" }} orientation="horizontal">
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
export default function PinnedRisks({ items }: { items: readonly SelectedRisk[] }) {
  return (
    <VStack as="section" aria-labelledby="pinned-risks-heading" gap={3}>
      <Heading id="pinned-risks-heading" level={3}>Risks ({items.length})</Heading>
      <Text as="p" color="secondary">
        Risks from the risk register at the revision the engagement holds, each with the acceptance it holds.
      </Text>
      <VStack as="ul" gap={5} aria-label="Selected risks">
        {items.map((risk) => <PinnedRisk key={risk.id} risk={risk} />)}
      </VStack>
    </VStack>
  );
}
