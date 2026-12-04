/** The search parameter that holds the starter controls flow open, and the step it is on. */
export const STARTER_PARAM = "starter";

export const STARTER_STEPS = ["frameworks", "controls", "owner", "review"] as const;
export type StarterStep = (typeof STARTER_STEPS)[number];

/** The step the URL names, or undefined while the flow is closed or the value is not a step. */
export function parseStarterStep(search: string): StarterStep | undefined {
  const values = new URLSearchParams(search).getAll(STARTER_PARAM);
  return values.length === 1 ? STARTER_STEPS.find((step) => step === values[0]) : undefined;
}

/** `search` with the flow on `step`, or closed when no step is given. Every other parameter stays. */
export function starterSearch(search: string, step?: StarterStep) {
  const params = new URLSearchParams(search);
  params.delete(STARTER_PARAM);
  if (step) params.set(STARTER_PARAM, step);
  return `?${params}`;
}
