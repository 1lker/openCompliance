import { useTranslation } from "react-i18next";
import { Icon } from "@astryxdesign/core/Icon";
import { ListItem } from "@astryxdesign/core/List";
import { Text } from "@astryxdesign/core/Text";
import type { Observation } from "../api";
import { DateText } from "../ui/DateText";
import { InlineFacts, Rows } from "../ui/layout";
import { ObservationDetailText } from "./ObservationDetailText";

/** The closing sentence some connectors write on each part of a check: the part's own outcome. */
const PART_OUTCOME = /\s*This part (passed|did not pass)\.\s*$/;

function partOf(detail: string): { text: string; passed?: boolean } {
  const match = PART_OUTCOME.exec(detail);
  if (!match) return { text: detail };
  return { text: detail.slice(0, match.index), passed: match[1] === "passed" };
}

function sameMinute(a: string, b: string): boolean {
  return Math.floor(Date.parse(a) / 60_000) === Math.floor(Date.parse(b) / 60_000);
}

/**
 * A check's observations, one short row per part: its name with a pass or fail mark when the part says, and its
 * finding. Nothing the peek already shows is said again: a source every part shares is named once above the rows,
 * and a part's time only when it differs from the time the check was checked.
 */
export function CompactObservations({ observations, checkedAt }: {
  observations: readonly Observation[];
  /** When the check was checked, already shown in the peek's facts. */
  checkedAt: string;
}) {
  const { t } = useTranslation("evidence-connectors");
  const first = observations[0];
  const sharedSource = first !== undefined && observations.every((item) => item.source === first.source);
  const facts = (observation: Observation) => [
    sharedSource ? undefined : <bdi key="source">{observation.source}</bdi>,
    sameMinute(observation.recordedAt, checkedAt) ? undefined : <DateText key="time" value={observation.recordedAt} withTime />,
  ].filter((item) => item !== undefined);
  return (
    <>
      {sharedSource && (
        <Text type="supporting" color="secondary"><bdi>{first.source}</bdi></Text>
      )}
      <Rows kind="log" aria-label={t("evidence.observations")}>
        {observations.map((observation) => {
          const part = partOf(observation.detail);
          return (
            <ListItem
              key={observation.id}
              align="start"
              startContent={part.passed === undefined ? undefined : (
                <Icon
                  icon={part.passed ? "check" : "error"}
                  size="sm"
                  color={part.passed ? "success" : "error"}
                  aria-label={part.passed ? t("evidence.partPassed") : t("evidence.partDidNotPass")}
                />
              )}
              label={<Text type="label" weight="semibold">{observation.label}</Text>}
              description={facts(observation).length === 0 ? <ObservationDetailText detail={part.text} /> : (
                <>
                  <Text type="supporting" color="secondary">
                    <InlineFacts items={facts(observation)} />
                  </Text>
                  <ObservationDetailText detail={part.text} />
                </>
              )}
            />
          );
        })}
      </Rows>
    </>
  );
}
