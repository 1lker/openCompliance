import type { OutcomeStep } from "./OutcomePanel";

/** The length of the day in an ISO date or time: `YYYY-MM-DD`. */
const ISO_DAY_LENGTH = 10;

/**
 * What happened, in the order it happened, then what is still open. A record that is entered afterwards can hold a
 * review or an answer older than its other steps. Steps of one day keep their given order, and a done step without a
 * date stays behind the one it was given after. So does a step that was passed over: nothing is recorded for it, and a
 * later one is done.
 */
export function inOrderOfEvents(steps: OutcomeStep[]): OutcomeStep[] {
  const lastDone = steps.map((step) => step.state).lastIndexOf("done");
  const isPast = (step: OutcomeStep, index: number) =>
    step.state === "done" || (step.state === "todo" && !step.date && index < lastDone);
  let day = "";
  const past = steps.filter(isPast).map((step) => {
    day = step.date?.slice(0, ISO_DAY_LENGTH) ?? day;
    return { step, day };
  });
  return [
    ...past.sort((a, b) => a.day.localeCompare(b.day)).map(({ step }) => step),
    ...steps.filter((step, index) => !isPast(step, index)),
  ];
}
