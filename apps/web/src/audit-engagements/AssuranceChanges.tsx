import { translate, inlineCount } from "../i18n/auditEngagements";
import { useTranslation } from "react-i18next";
import { ListItem } from "@astryxdesign/core/List";
import { frameworkName } from "../framework-packs/frameworkFamilies";
import { Text } from "@astryxdesign/core/Text";
import { DateText } from "../ui/DateText";
import { InlineFacts, Rows, TightStack } from "../ui/layout";
import { personName } from "../ui/Person";
import { Region } from "../ui/Region";
import { assuranceLabel, type AssuranceChange, type AssuranceValues } from "./assurance";

function packText(values: AssuranceValues) {
  return values.frameworkPack ? translate("valueEditionEdition", { value: frameworkName(values.frameworkPack), edition: values.frameworkPack.edition }) : translate("notSpecified");
}

function scopeText(values: AssuranceValues) {
  return values.scopeEntries.length > 0 ? values.scopeEntries.map((entry) => entry.name).join(", ") : translate("notSpecified");
}

/** What one change altered, one line per attribute, in the order the engagement lists them. */
function changedLines({ previous, current }: AssuranceChange): string[] {
  return [
    [translate("auditType"), assuranceLabel(previous.assuranceType), assuranceLabel(current.assuranceType)],
    [translate("framework"), packText(previous), packText(current)],
    [translate("programScope"), scopeText(previous), scopeText(current)],
    [translate("auditorFirm"), previous.auditorFirm ?? translate("notSpecified"), current.auditorFirm ?? translate("notSpecified")],
  ].filter(([, before, after]) => before !== after)
    .map(([label, before, after]) => translate("labelBeforeToAfter", { label, before, after }));
}

/**
 * Changes to what the engagement assures, made after it was released to its audit team: when,
 * who, what changed from what to what, and why.
 */
export default function AssuranceChanges({ items }: { items: readonly AssuranceChange[] }) {
  const { t: auditT } = useTranslation("audit-engagements");
  return (
    <Region
      title={auditT("changesDuringFieldworkValue")}
      meta={inlineCount(items.length)}
      headingId="assurance-changes-heading"
      level={2}
      description={auditT("eachChangeToTheAuditTypeFrameworkProgramScope")}
    >
      <Rows aria-label={auditT("changesDuringFieldwork")}>
        {items.map((change) => {
          const lines = changedLines(change);
          return (
            <ListItem
              key={change.id}
              label={<Text weight="semibold">{lines.length > 0 ? lines.join(" · ") : auditT("restatedWithoutAChange")}</Text>}
              description={(
                <TightStack as="span">
                  <InlineFacts
                    items={[
                      personName(change.changedBy),
                      <DateText value={change.changedAt} withTime />,
                    ]}
                  />
                  <Text>{auditT("reasonWithdrawnReason", { withdrawnReason: change.reason })}</Text>
                </TightStack>
              )}
            />
          );
        })}
      </Rows>
    </Region>
  );
}
