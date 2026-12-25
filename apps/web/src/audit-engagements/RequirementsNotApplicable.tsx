import { Text } from "@astryxdesign/core/Text";
import { useTranslation } from "react-i18next";
import { DateText } from "../ui/DateText";
import { InlineFacts, ListRow, RequirementCode, Rows } from "../ui/layout";
import { Person } from "../ui/Person";
import { Region } from "../ui/Region";
import { WrittenText } from "../ui/WrittenText";
import { PinnedPages } from "./PinnedPages";
import type { NotApplicableRequirement } from "./types";

/** The requirements of the engagement's framework that the workspace decided do not apply, each with its reason. */
export function RequirementsNotApplicable({ requirements }: { requirements: readonly NotApplicableRequirement[] }) {
  const { t } = useTranslation("audit-engagements");
  const label = t("requirementsNotApplicable");
  return (
    <Region title={label} level={2}>
      <PinnedPages items={requirements} label={label}>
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
      </PinnedPages>
    </Region>
  );
}
