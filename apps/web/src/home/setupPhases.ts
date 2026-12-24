import type { StageKey, StepKey } from "./setupChecklist";

/** The first phase also includes the separately loaded company profile. */
export const SETUP_PHASES = ["getSetUp", "bringTeam", "closeGaps", "prepareAudit"] as const;
type Phase = (typeof SETUP_PHASES)[number];

/** Declaration order is reading order. A new API step must have a phase before TypeScript will build. */
const phaseByStep = {
  frameworks_active: "getSetUp",
  // Controls come first: the applicability statement lists them, and they are the first records a new program needs.
  requirements_mapped: "getSetUp",
  scope_recorded: "getSetUp",
  applicability_recorded: "getSetUp",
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

/**
 * The one phase the checklist shows outside its stage view: the first with an open step. The company profile counts as
 * a step of the first phase.
 */
export function openPhase(isOpen: (key: StepKey) => boolean, isProfileOpen: boolean) {
  return SETUP_PHASES.find((phase) => (phase === "getSetUp" && isProfileOpen) || phaseSteps(phase).some(isOpen));
}

/** A step's place in the checklist's reading order; a step only the stage view lists comes last. */
export function setupOrder(key: StepKey) {
  return isRoadmapStep(key) ? STEP_KEYS.indexOf(key) : STEP_KEYS.length;
}

/** The stage keys accepted by the checklist parser. */
export const STAGE_KEYS: readonly string[] = [
  "frameworks_and_scope", "controls_and_owners", "policies", "evidence", "people", "systems", "vendors", "risks", "audit",
] satisfies StageKey[];
