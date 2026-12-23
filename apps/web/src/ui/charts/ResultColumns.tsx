import { useTranslation } from "react-i18next";
import { formatCount, formatNumberChange } from "../format";
import { ChartAxis } from "./ChartAxis";
import { useStepReader, type ChartStep } from "./useStepReader";
import "./charts.css";

/** How many tests had each result in one step. `collected` is false where nothing ran: the step is a gap. */
export type ResultCounts = {
  collected: boolean;
  failed: number;
  insufficientEvidence: number;
  passed: number;
  noResult: number;
  /** A result that counted then has been deleted since, so the counts can differ from what they were. */
  resultsDeleted: boolean;
};

type ResultKey = Exclude<keyof ResultCounts, "collected" | "resultsDeleted">;

/** The results from the baseline up: what needs work stands on the baseline, where lengths compare best. */
const RESULTS = ["failed", "insufficientEvidence", "passed", "noResult"] as const satisfies readonly ResultKey[];

function total(counts: ResultCounts): number {
  return RESULTS.reduce((sum, key) => sum + counts[key], 0);
}

/** The top of the count axis: the next round number at or above the largest column, so its half is whole. */
function axisTop(largest: number): number {
  if (largest <= 2) return 2;
  const magnitude = 10 ** Math.floor(Math.log10(largest));
  const top = [1, 2, 4, 5, 6, 8, 10].map((step) => step * magnitude).find((step) => step >= largest) ?? 10 * magnitude;
  return top % 2 === 0 ? top : top + 1;
}

/**
 * The steps a change is counted between: the last one with results, and the first whose counts miss no deleted result.
 * Every step holds what stood at its end, so one that is still under way compares like any other.
 */
export function comparedSteps(values: readonly ResultCounts[]): { first: number; last: number } | undefined {
  const last = values.map((counts) => counts.collected).lastIndexOf(true);
  if (last < 0) return undefined;
  const first = values.findIndex((counts) => counts.collected && !counts.resultsDeleted);
  return { first: first < 0 ? last : Math.min(first, last), last };
}

function Column({ counts, top }: { counts: ResultCounts; top: number }) {
  if (!counts.collected) return null;
  return (
    <span className="oc-chart-column" style={{ blockSize: `${(total(counts) / top) * 100}%` }}>
      {RESULTS.filter((key) => counts[key] > 0).map((key) => (
        <span key={key} className="oc-chart-part" data-result={key} style={{ flexGrow: counts[key] }} />
      ))}
    </span>
  );
}

/**
 * Tests by result over time (DESIGN.md "Charts over time"): one column per step, failed on the baseline, then
 * insufficient evidence, passed and the tests without a result. A step in which nothing was collected is an empty
 * slot, never a column of passes. The counts above the plot are both the legend and the readout: they are the last
 * step's until the reader points at another or moves with the arrow keys, with how each count changed since the
 * period's first step with results.
 */
export function ResultColumns({ label, steps, values }: {
  label: string;
  steps: readonly ChartStep[];
  /** One entry per step. */
  values: readonly ResultCounts[];
}) {
  const { t } = useTranslation("trends");
  const names: Record<ResultKey, string> = {
    failed: t("result.failed"),
    insufficientEvidence: t("result.insufficientEvidence"),
    passed: t("result.passed"),
    noResult: t("result.noResult"),
  };
  const first = comparedSteps(values)?.first ?? -1;
  const top = axisTop(Math.max(0, ...values.filter((counts) => counts.collected).map(total)));
  const reader = useStepReader({
    label,
    count: steps.length,
    valueText: (index) => {
      const counts = values[index];
      return [
        steps[index]?.label,
        ...(counts?.resultsDeleted ? [t("resultsDeleted")] : []),
        ...(counts?.collected ? RESULTS.map((key) => `${names[key]} ${formatCount(counts[key])}`) : [t("notCollected")]),
      ].join(", ");
    },
  });
  const shown = values[reader.index];
  const start = values[first];
  const compared = shown?.collected && start && !shown.resultsDeleted && reader.index > first ? start : undefined;
  return (
    <div className="oc-chart">
      <div className="oc-chart-readout" aria-hidden="true">
        <p className="oc-chart-period">
          <span>{steps[reader.index]?.label}</span>
          {!shown?.collected && <span className="oc-chart-note">{t("notCollected")}</span>}
          {shown?.resultsDeleted && <span className="oc-chart-note">{t("resultsDeleted")}</span>}
          {compared && <span className="oc-chart-note">{t("changeSince", { period: steps[first]?.label })}</span>}
        </p>
        <ul className="oc-chart-figures">
          {RESULTS.map((key) => (
            <li key={key}>
              <span className="oc-chart-figure-label">
                <span className="oc-chart-swatch" data-result={key} />
                {names[key]}
              </span>
              <span className="oc-chart-figure">
                <span className="oc-chart-value">{shown?.collected ? formatCount(shown[key]) : "–"}</span>
                {shown && compared && shown[key] !== compared[key] && <span className="oc-chart-change">{formatNumberChange(shown[key] - compared[key])}</span>}
              </span>
            </li>
          ))}
        </ul>
      </div>
      <div className="oc-chart-body">
        <div className="oc-chart-scale" aria-hidden="true">
          {[top, top / 2, 0].map((value) => <span key={value}>{formatCount(value)}</span>)}
        </div>
        <div className="oc-chart-plot" data-pointed={reader.isPointed || undefined} {...reader.plotProps}>
          <span className="oc-chart-line" data-at="top" />
          <span className="oc-chart-line" data-at="middle" />
          {values.map((counts, index) => (
            <span key={steps[index]?.key} className="oc-chart-slot"
              data-current={(reader.isPointed && index === reader.index) || undefined}>
              <Column counts={counts} top={top} />
            </span>
          ))}
        </div>
        <ChartAxis steps={steps} />
      </div>
    </div>
  );
}

/**
 * The same columns as a small picture for a row of a table, whose cells say the figures. It has a scale of its own:
 * rows compare in shape, their counts in words.
 */
export function ResultSpark({ values }: { values: readonly ResultCounts[] }) {
  const top = Math.max(1, ...values.filter((counts) => counts.collected).map(total));
  return (
    <span className="oc-chart-spark" aria-hidden="true">
      {values.map((counts, index) => (
        <span key={index} className="oc-chart-slot"><Column counts={counts} top={top} /></span>
      ))}
    </span>
  );
}
