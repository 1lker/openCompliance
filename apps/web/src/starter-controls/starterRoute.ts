/** The search parameter of an arrival link to the starter controls flow: it opens the flow on a step and is then removed. */
export const STARTER_PARAM = "starter";

export const STARTER_STEPS = ["frameworks", "controls", "owner", "review"] as const;
export type StarterStep = (typeof STARTER_STEPS)[number];
/** What the starter controls drawer can open directly onto: a starter-set step, mapping review, or the import flow. */
export type StarterOpenTarget = StarterStep | "import" | "mappings";

/** The step the URL names, or undefined while there is no arrival link or its value is not a step. */
export function parseStarterStep(search: string): StarterStep | undefined {
  const values = new URLSearchParams(search).getAll(STARTER_PARAM);
  return values.length === 1 ? STARTER_STEPS.find((step) => step === values[0]) : undefined;
}

/** `search` without the arrival parameter; every other parameter stays. */
export function starterSearch(search: string) {
  const params = new URLSearchParams(search);
  params.delete(STARTER_PARAM);
  return `?${params}`;
}
