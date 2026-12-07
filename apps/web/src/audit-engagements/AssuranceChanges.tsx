import { List, ListItem } from "@astryxdesign/core/List";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { DateText } from "../ui/DateText";
import { Fact } from "../ui/Fact";
import { personName } from "../ui/Person";
import { Region } from "../ui/Region";
import { assuranceLabel, type AssuranceChange, type AssuranceValues } from "./assurance";

const NONE = "none";

function packText(values: AssuranceValues) {
  return values.frameworkPack ? `${values.frameworkPack.name}, edition ${values.frameworkPack.edition}` : NONE;
}

function scopeText(values: AssuranceValues) {
  return values.scopeEntries.length > 0 ? values.scopeEntries.map((entry) => entry.name).join(", ") : NONE;
}

/** What one change altered, one line per attribute, in the order the engagement lists them. */
function changedLines({ previous, current }: AssuranceChange): string[] {
  return [
    ["Audit type", assuranceLabel(previous.assuranceType), assuranceLabel(current.assuranceType)],
    ["Framework", packText(previous), packText(current)],
    ["Program scope", scopeText(previous), scopeText(current)],
    ["Auditor firm", previous.auditorFirm ?? NONE, current.auditorFirm ?? NONE],
  ].filter(([, before, after]) => before !== after)
    .map(([label, before, after]) => `${label}: ${before} to ${after}`);
}

/**
 * Changes to what the engagement assures, made after it was released to its audit team: when,
 * who, what changed from what to what, and why.
 */
export default function AssuranceChanges({ items }: { items: readonly AssuranceChange[] }) {
  return (
    <Region
      title={`Changes during fieldwork (${items.length})`}
      headingId="assurance-changes-heading"
      level={2}
      description="Each change to the audit type, framework, program scope or auditor firm after the audit team was given the engagement."
    >
      <List hasDividers edge="flush" aria-label="Changes during fieldwork">
        {items.map((change) => {
          const lines = changedLines(change);
          return (
            <ListItem
              key={change.id}
              label={<Text type="body" weight="semibold">{lines.length > 0 ? lines.join(" · ") : "Restated without a change"}</Text>}
              description={(
                <VStack as="span" gap={1}>
                  <Text type="supporting" color="secondary" className="oc-facts-line" hasTabularNumbers>
                    <Fact>{personName(change.changedBy)}</Fact>
                    <Fact><DateText value={change.changedAt} withTime /></Fact>
                  </Text>
                  <Text type="body">Reason: {change.reason}</Text>
                </VStack>
              )}
            />
          );
        })}
      </List>
    </Region>
  );
}
