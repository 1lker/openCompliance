import { Text } from "@astryxdesign/core/Text";
import { useTranslation } from "react-i18next";
import { DateText } from "../ui/DateText";
import { formatCount } from "../ui/format";
import { InlineFacts, ListRow, RequirementCode, Rows } from "../ui/layout";
import { Person } from "../ui/Person";
import { Region } from "../ui/Region";
import { WrittenText } from "../ui/WrittenText";
import { PinnedPages } from "./PinnedPages";
import type { NotApplicableRequirement } from "./types";

/**
 * The requirements of the engagement's framework that the workspace decided do not apply, each with its reason, and how
 * many the Statement of Applicability excludes: that statement gives their reasons.
 */
export function RequirementsNotApplicable({ requirements, excludedInStatement }: {
  requirements: readonly NotApplicableRequirement[];
  excludedInStatement: number;
}) {
  const { t } = useTranslation("audit-engagements");
  const label = t("requirementsNotApplicable");
  return (
    <Region title={label} level={2}>
      {requirements.length > 0 && <PinnedPages items={requirements} label={label}>
        {(shown) => (
          <Rows kind="log" aria-label={label}>
            {shown.map((requirement) => (
              <ListRow
                key={`${requirement.framework}:${requirement.identifier}`}
                title={<><RequirementCode>{requirement.identifier}</RequirementCode> {requirement.title}</>}
                meta={(
                  <InlineFacts
                    items={[<Person key="who" person={requirement.decidedBy} inline />, <DateText key="when" value={requirement.decidedAt} />]}
                  />
                )}
                body={requirement.reason ? <WrittenText>{requirement.reason}</WrittenText> : <Text color="secondary">{t("noReasonRecorded")}</Text>}
              />
            ))}
          </Rows>
        )}
      </PinnedPages>}
      {excludedInStatement > 0 && <Text as="p">{t("excludedInStatement", { value: formatCount(excludedInStatement) })}</Text>}
    </Region>
  );
}
