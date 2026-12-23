import type { OutcomeStep } from "./OutcomePanel";

/** The length of the day in an ISO date or time: `YYYY-MM-DD`. */
const ISO_DAY_LENGTH = 10;

/**
 * What happened, in the order it happened, then what is still open. A record that is entered afterwards can hold a
 * review or an answer older than its other steps. Steps of one day keep their given order, and a done step without a
 * date stays behind the one it was given after.
 */
export function inOrderOfEvents(steps: OutcomeStep[]): OutcomeStep[] {
  let day = "";
  const done = steps.filter((step) => step.state === "done").map((step) => {
    day = step.date?.slice(0, ISO_DAY_LENGTH) ?? day;
    return { step, day };
  });
  return [
    ...done.sort((a, b) => a.day.localeCompare(b.day)).map(({ step }) => step),
    ...steps.filter((step) => step.state !== "done"),
  ];
}
