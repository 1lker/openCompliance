import { ListItem } from "@astryxdesign/core/List";
import { frameworkName } from "../framework-packs/frameworkFamilies";
import { Text } from "@astryxdesign/core/Text";
import { DateText } from "../ui/DateText";
import { InlineFacts, Rows, TightStack } from "../ui/layout";
import { personName } from "../ui/Person";
import { Region } from "../ui/Region";
import { assuranceLabel, type AssuranceChange, type AssuranceValues } from "./assurance";

const NONE = "none";

function packText(values: AssuranceValues) {
  return values.frameworkPack ? `${frameworkName(values.frameworkPack)}, edition ${values.frameworkPack.edition}` : NONE;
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
      <Rows aria-label="Changes during fieldwork">
        {items.map((change) => {
          const lines = changedLines(change);
          return (
            <ListItem
              key={change.id}
              label={<Text weight="semibold">{lines.length > 0 ? lines.join(" · ") : "Restated without a change"}</Text>}
              description={(
                <TightStack as="span">
                  <InlineFacts
                    items={[
                      personName(change.changedBy),
                      <DateText value={change.changedAt} withTime />,
                    ]}
                  />
                  <Text>Reason: {change.reason}</Text>
                </TightStack>
              )}
            />
          );
        })}
      </Rows>
    </Region>
  );
}
