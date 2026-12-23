import type { ChartStep } from "./useStepReader";

/** The most steps named under a chart as wide as the page; the others are read by pointing at them. */
const NAMED_STEPS_MAX = 6;
/** The same under a chart on a tile, a third as wide. */
const NAMED_STEPS_TILE_MAX = 4;

/**
 * The days under a chart, counted back from its last step so that the newest is always named. Every second one gives
 * way on a phone (`charts.css`).
 */
export function ChartAxis({ steps, isTile = false }: { steps: readonly ChartStep[]; isTile?: boolean }) {
  const every = Math.ceil(steps.length / (isTile ? NAMED_STEPS_TILE_MAX : NAMED_STEPS_MAX));
  return (
    <div className="oc-chart-axis" aria-hidden="true">
      {steps.map((step, index) => {
        const back = steps.length - 1 - index;
        return (
          <span key={step.key} className="oc-chart-tick" data-second={(back / every) % 2 === 1 || undefined}>
            {back % every === 0 && <span>{step.tick}</span>}
          </span>
        );
      })}
    </div>
  );
}
