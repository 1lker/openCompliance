import { EmptyState } from "@astryxdesign/core/EmptyState";
import { ListItem } from "@astryxdesign/core/List";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { MemberPerson } from "../people/useMemberPeople";
import { scopeKinds } from "../program-scope/transport";
import { DateText } from "../ui/DateText";
import { Facts, Region, Rows, TightStack } from "../ui/layout";
import { WrittenText } from "../ui/WrittenText";
import { treatmentStrategies, type Risk } from "./transport";

/**
 * The Details tab of a risk record page: full risk statement, treatment plan rationale,
 * linked scope entries by name (no raw IDs), and record authorship metadata.
 */
export default function RiskDetails({ risk }: { risk: Risk }) {
  return (
    <>
      <Region title="Risk statement">
        <WrittenText as="p">{risk.riskStatement}</WrittenText>
      </Region>
      <Region title="Treatment plan" meta={risk.treatment ? treatmentStrategies[risk.treatment.strategy] : undefined}>
        {risk.treatment ? (
          <WrittenText as="p">{risk.treatment.rationale}</WrittenText>
        ) : (
          <EmptyState isCompact headingLevel={3} title="No treatment plan yet"
            description="Reassess this risk to record a treatment strategy and rationale." />
        )}
      </Region>
      <Region title="Scope entries" meta={risk.scopeEntries.length > 0 ? String(risk.scopeEntries.length) : undefined}>
        {risk.scopeEntries.length > 0 ? (
          <Rows aria-label="Scope entries">
            {risk.scopeEntries.map((entry) => (
              <ListItem key={entry.id} label={entry.name} description={scopeKinds[entry.kind]} />
            ))}
          </Rows>
        ) : (
          <EmptyState isCompact headingLevel={3} title="No scope entries linked"
            description="Reassess this risk to link systems, entities or environments in scope." />
        )}
      </Region>
      <Region title="Record details">
        <Facts placement="page">
          <MetadataListItem label="Revision">
            <Text hasTabularNumbers>Revision {risk.revision}</Text>
          </MetadataListItem>
          <MetadataListItem label="Recorded by">
            <TightStack>
              <MemberPerson person={risk.createdBy} inline />
              <Text type="supporting" color="secondary"><DateText value={risk.createdAt} withTime /></Text>
            </TightStack>
          </MetadataListItem>
          {risk.revision > 1 && (
            <MetadataListItem label="Last reassessed by">
              <TightStack>
                <MemberPerson person={risk.revisedBy} inline />
                <Text type="supporting" color="secondary"><DateText value={risk.revisedAt} withTime /></Text>
              </TightStack>
            </MetadataListItem>
          )}
        </Facts>
      </Region>
    </>
  );
}
