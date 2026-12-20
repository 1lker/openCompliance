import type { StageKey, StepKey } from "./setupChecklist";

/** The first phase also includes the separately loaded company profile. */
export const SETUP_PHASES = ["getSetUp", "bringTeam", "closeGaps", "prepareAudit"] as const;
type Phase = (typeof SETUP_PHASES)[number];

/** Declaration order is reading order. A new API step must have a phase before TypeScript will build. */
const phaseByStep = {
  frameworks_active: "getSetUp",
  scope_recorded: "getSetUp",
  applicability_recorded: "getSetUp",
  requirements_mapped: "getSetUp",
  responsibilities_assigned: "getSetUp",
  owners_assigned: "getSetUp",
  connectors_working: "getSetUp",
  policies_in_force: "bringTeam",
  policies_acknowledged: "bringTeam",
  training_completed: "bringTeam",
  evidence_collected: "closeGaps",
  reviews_scheduled: "closeGaps",
  vendors_tiered: null, // Available in the full stage view only.
  risks_assessed: "closeGaps",
  risks_approved: "closeGaps",
  auditor_invited: "prepareAudit",
  auditor_request_list_ready: "prepareAudit",
} as const satisfies Record<StepKey, Phase | null>;

export const STEP_KEYS = Object.keys(phaseByStep) as StepKey[];

export function isRoadmapStep(key: StepKey) {
  return phaseByStep[key] !== null;
}

export function phaseSteps(phase: Phase) {
  return STEP_KEYS.filter((key) => phaseByStep[key] === phase);
}

/** The first step for each stage reserves its title and status while setup loads.
 * Once loaded, the server decides which steps and stage titles are actually present. */
const firstStepByStage = {
  frameworks_and_scope: "frameworks_active",
  controls_and_owners: "requirements_mapped",
  policies: "policies_in_force",
  evidence: "evidence_collected",
  people: "policies_acknowledged",
  systems: "connectors_working",
  vendors: "vendors_tiered",
  risks: "risks_assessed",
  audit: "auditor_invited",
} as const satisfies Record<StageKey, StepKey>;

export const STAGE_KEYS = Object.keys(firstStepByStage);
const starts = new Set<StepKey>(Object.values(firstStepByStage));

export const SETUP_PHASE_ROWS = SETUP_PHASES.map((phase) => {
  const rows = phaseSteps(phase).map((key) => ({ startsGroup: starts.has(key) }));
  if (phase === "getSetUp") rows.unshift({ startsGroup: false });
  return rows;
});
