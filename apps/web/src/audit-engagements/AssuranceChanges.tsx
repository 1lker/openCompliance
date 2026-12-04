import { Heading } from "@astryxdesign/core/Heading";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { DateText } from "../ui/DateText";
import { personName } from "../ui/Person";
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
    <VStack as="section" aria-labelledby="assurance-changes-heading" gap={2}>
      <Heading id="assurance-changes-heading" level={3}>Changes during fieldwork ({items.length})</Heading>
      <Text as="p" color="secondary">
        Each change to the audit type, framework, program scope or auditor firm after the audit team was given the engagement.
      </Text>
      <VStack as="ul" gap={3} aria-label="Changes during fieldwork">
        {items.map((change) => {
          const lines = changedLines(change);
          return (
            <VStack as="li" key={change.id} gap={0}>
              <Text weight="semibold">{personName(change.changedBy)}</Text>
              <Text color="secondary" hasTabularNumbers><DateText value={change.changedAt} withTime /></Text>
              {lines.length > 0
                ? lines.map((line) => <Text key={line}>{line}</Text>)
                : <Text>Restated without a change</Text>}
              <Text>Reason: {change.reason}</Text>
            </VStack>
          );
        })}
      </VStack>
    </VStack>
  );
}
