import { Text } from "@astryxdesign/core/Text";
import { useTranslation } from "react-i18next";
import { incidentDetailHref } from "../incidents/route";
import { formatMinutes } from "../shared/duration";
import { DateText } from "../ui/DateText";
import { InlineFacts, ListRow, Rows, StatTile, TileGrid } from "../ui/layout";
import { LevelMark } from "../ui/status/LevelMark";
import { StatusMark } from "../ui/status/StatusMark";
import { impactLevels, type Revision } from "./api";
import { exerciseResult } from "./processTargets";

export function ImpactLevel({ record }: { record: Revision }) {
  const { t } = useTranslation("policies-risks-checks", { keyPrefix: "registers.process" });
  const level = impactLevels.find(value => value === record.details?.impactLevel);
  return level ? <LevelMark level={level} label={t(level)} isQuiet /> : null;
}

/** A target as its length of time, or in quiet ink that none is set. */
export function Target({ minutes }: { minutes: number | null | undefined }) {
  const { t } = useTranslation("policies-risks-checks", { keyPrefix: "registers.process" });
  return minutes == null ? <Text color="secondary">{t("notSet")}</Text> : <>{formatMinutes(minutes)}</>;
}

/** The three figures a recovery is planned by, on the process's own page. */
export function TargetTiles({ record }: { record: Revision }) {
  const { t } = useTranslation("policies-risks-checks", { keyPrefix: "registers.process" });
  const d = record.details;
  return (
    <TileGrid maxColumns={3} aria-label={t("targets")}>
      <StatTile label={t("tolerable")} value={<Target minutes={d?.tolerableMinutes} />} />
      <StatTile label={t("recoveryTime")} value={<Target minutes={d?.recoveryTimeMinutes} />} />
      <StatTile label={t("recoveryPoint")} value={<Target minutes={d?.recoveryPointMinutes} />} />
    </TileGrid>
  );
}

/** The latest exercises that rehearsed the process, each with what it measured against today's targets. */
export function ProcessExercises({ record }: { record: Revision }) {
  const { t } = useTranslation("policies-risks-checks", { keyPrefix: "registers.process" });
  const exercises = record.exercises ?? [];
  if (exercises.length === 0) return <Text color="secondary">{t("noExercises")}</Text>;
  return (
    <Rows aria-label={t("exercises")}>
      {exercises.map(exercise => {
        const result = exerciseResult(record, exercise);
        return (
          <ListRow key={exercise.id}
            title={exercise.title} href={incidentDetailHref(exercise.id, { tab: "exercise" })}
            status={result === "missed" ? <StatusMark form="failure" label={t("missed")} size="supporting" />
              : result === "met" ? <StatusMark form="done" label={t("met")} size="supporting" /> : undefined}
            meta={<InlineFacts>
              {exercise.recoveryTimeMinutes != null && t("measuredTime", { time: formatMinutes(exercise.recoveryTimeMinutes) })}
              {exercise.recoveryPointMinutes != null && t("measuredPoint", { time: formatMinutes(exercise.recoveryPointMinutes) })}
              {exercise.recoveryTimeMinutes == null && exercise.recoveryPointMinutes == null && t("notMeasured")}
            </InlineFacts>}
            date={<DateText value={exercise.startedAt} />} />
        );
      })}
    </Rows>
  );
}
