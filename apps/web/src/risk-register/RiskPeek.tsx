import { Button } from "@astryxdesign/core/Button";
import { Divider } from "@astryxdesign/core/Divider";
import { Heading } from "@astryxdesign/core/Heading";
import { Link } from "@astryxdesign/core/Link";
import { List, ListItem } from "@astryxdesign/core/List";
import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { useIsNarrow } from "../my-work/useIsNarrow";
import { MemberPerson } from "../people/useMemberPeople";
import { scopeKinds } from "../program-scope/transport";
import { DateText } from "../ui/DateText";
import { InfoDrawer } from "../ui/overlay/InfoDrawer";
import { WrittenText } from "../ui/WrittenText";
import { riskRecordHref, type RiskTab } from "./route";
import { riskAcceptanceSummary, RiskStatusCell } from "./riskStatus";
import { riskLevels, treatmentStrategies, type Risk } from "./transport";

/**
 * Heavy-record side peek for a risk (DESIGN.md 1.2 & 1.3): summary facts, statement, treatment plan,
 * scope entries (by name, no raw IDs), one link per record tab, and footer with Open full record + Reassess risk.
 */
export default function RiskPeek({ risk, isOpen, disabled, onClose, onReassess }: {
  risk: Risk;
  isOpen: boolean;
  disabled: boolean;
  onClose: () => void;
  onReassess: (risk: Risk) => void;
}) {
  const narrow = useIsNarrow();
  const acceptanceSummary = riskAcceptanceSummary(risk);
  const sections: { tab: RiskTab; label: string; meta?: string }[] = [
    { tab: "controls", label: "Treatment controls" },
    { tab: "exceptions", label: "Exceptions", meta: String(risk.exceptions.length) },
    { tab: "acceptance", label: "Acceptance", meta: acceptanceSummary },
    { tab: "details", label: "Details", meta: `${risk.scopeEntries.length} scope ${risk.scopeEntries.length === 1 ? "entry" : "entries"}` },
    { tab: "history", label: "History", meta: `Revision ${risk.revision}` },
  ];

  return (
    <InfoDrawer
      title={risk.title}
      subtitle={`Risk · Revision ${risk.revision}`}
      isOpen={isOpen}
      onClose={onClose}
      footer={(
        <>
          <Button label="Open full record" variant="secondary" href={riskRecordHref(risk.id)} />
          <Button id={`peek-reassess-${risk.id}`} label="Reassess risk" variant="primary" isDisabled={disabled} onClick={() => onReassess(risk)} />
        </>
      )}
    >
      <VStack gap={4}>
        <RiskStatusCell risk={risk} />
        <MetadataList orientation="vertical" label={{ position: narrow ? "top" : "start" }}>
          <MetadataListItem label="Owner">
            <MemberPerson person={risk.owner} operator={risk.ownerActive} inline />
          </MetadataListItem>
          <MetadataListItem label="Likelihood">
            <Text color={risk.likelihood ? "primary" : "secondary"}>
              {risk.likelihood ? riskLevels[risk.likelihood] : "Not assessed"}
            </Text>
          </MetadataListItem>
          <MetadataListItem label="Impact">
            <Text color={risk.impact ? "primary" : "secondary"}>
              {risk.impact ? riskLevels[risk.impact] : "Not assessed"}
            </Text>
          </MetadataListItem>
          <MetadataListItem label="Treatment">
            <Text color={risk.treatment ? "primary" : "secondary"}>
              {risk.treatment ? treatmentStrategies[risk.treatment.strategy] : "None"}
            </Text>
          </MetadataListItem>
          <MetadataListItem label="Updated">
            <DateText value={risk.revisedAt} withTime />
          </MetadataListItem>
        </MetadataList>
        <WrittenText as="p">{risk.riskStatement}</WrittenText>
        {risk.treatment && (
          <VStack gap={1}>
            <Heading level={3} accessibilityLevel={2}>Treatment plan</Heading>
            <WrittenText as="p">{risk.treatment.rationale}</WrittenText>
          </VStack>
        )}
        {risk.scopeEntries.length > 0 && (
          <VStack gap={1}>
            <Heading level={3} accessibilityLevel={2}>Scope entries</Heading>
            <List aria-label="Scope entries" hasDividers edge="flush">
              {risk.scopeEntries.map((entry) => (
                <ListItem key={entry.id} label={entry.name} description={scopeKinds[entry.kind]} />
              ))}
            </List>
          </VStack>
        )}
        <Divider />
        <VStack gap={1}>
          <Heading level={3} accessibilityLevel={2}>Record sections</Heading>
          <List aria-label="Risk sections" hasDividers edge="flush">
            {sections.map((section) => (
              <ListItem
                key={section.tab}
                label={<Link href={riskRecordHref(risk.id, section.tab)} hasUnderline>{section.label}</Link>}
                endContent={section.meta ? <Text type="supporting" color="secondary" hasTabularNumbers>{section.meta}</Text> : undefined}
              />
            ))}
          </List>
        </VStack>
      </VStack>
    </InfoDrawer>
  );
}
