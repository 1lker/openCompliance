import { useState, type FocusEvent, type KeyboardEvent, type PointerEvent } from "react";

/** One step of a chart over time: a day, a week or a month. */
export type ChartStep = {
  key: string;
  /** The step's days in full, as the readout says them: "16 – 22 Dec 2026". */
  label: string;
  /** The step on the axis: "22 Dec". */
  tick: string;
  /** The step is cut short, by the period's edge or because it is still under way: its counts are never compared. */
  isPart?: boolean;
};

/**
 * Which step a chart's readout shows: the last one, until the pointer or the arrow keys are on another. The plot is
 * one slider, so a keyboard or screen reader user moves through the steps as they do in any slider and hears each
 * step's figures as its value; there is no floating tooltip.
 */
export function useStepReader({ label, count, valueText }: {
  label: string;
  count: number;
  /** The step and its figures in words. */
  valueText: (index: number) => string;
}) {
  const [pointed, setPointed] = useState<number | null>(null);
  const last = count - 1;
  const index = pointed === null ? last : Math.min(pointed, last);
  const moves: Record<string, number | null> = {
    ArrowLeft: Math.max(0, index - 1),
    ArrowDown: Math.max(0, index - 1),
    ArrowRight: Math.min(last, index + 1),
    ArrowUp: Math.min(last, index + 1),
    Home: 0,
    End: last,
    Escape: null,
  };
  const pointAt = (event: PointerEvent<HTMLElement>) => {
    const box = event.currentTarget.getBoundingClientRect();
    if (box.width === 0) return;
    const share = (event.clientX - box.left) / box.width;
    setPointed(Math.max(0, Math.min(last, Math.floor(share * count))));
  };
  return {
    index,
    /** The step is chosen, not only the last one at rest: it is marked in the plot. */
    isPointed: pointed !== null,
    plotProps: {
      role: "slider",
      tabIndex: 0,
      "aria-label": label,
      "aria-valuemin": 1,
      "aria-valuemax": count,
      "aria-valuenow": index + 1,
      "aria-valuetext": valueText(index),
      onPointerDown: pointAt,
      onPointerMove: pointAt,
      onPointerLeave: (event: PointerEvent<HTMLElement>) => {
        if (event.pointerType === "mouse") setPointed(null);
      },
      onBlur: (_event: FocusEvent<HTMLElement>) => setPointed(null),
      onKeyDown: (event: KeyboardEvent<HTMLElement>) => {
        const next = moves[event.key];
        if (next === undefined || event.altKey || event.ctrlKey || event.metaKey) return;
        // Escape on a chart at rest is left to whatever the chart sits in.
        if (next === null && pointed === null) return;
        event.preventDefault();
        setPointed(next);
      },
    },
  } as const;
}
