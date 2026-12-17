import type { ReactNode } from "react";
import "./phase-plan.css";

export type PlanPhaseStatus = "done" | "in_progress" | "late" | "upcoming" | "no_requests";

export type PlanPhase = {
  key: string;
  name: string;
  /** The phase's dates, as one range. */
  dates: ReactNode;
  status: PlanPhaseStatus;
  /** The status in words, from a status family (`PhaseStatusText`). */
  statusText: ReactNode;
  /** One quiet line of what the phase still waits for (`3 of 12 requests waiting`). */
  note?: ReactNode;
  /** How much of a phase in progress has passed, from 0 to 1: the filled part of its bar. */
  elapsed?: number;
};

/**
 * A dated plan in phases (DESIGN.md "Phase plans"): where the page has room, one row of equal columns, each a bar over
 * the phase's name, dates and status; in a narrow container the same phases as a list on one rail with a node each.
 * A done phase's bar is filled, a phase in progress is filled as far as today, a late one is drawn in the danger
 * fill and an upcoming one, or one that nothing was asked in, is the empty track. The words under each bar say the same, so colour is never the only sign.
 */
export function PhasePlan({ label, phases }: { label: string; phases: readonly PlanPhase[] }) {
  return (
    <div className="oc-plan">
      <ol className="oc-plan-track" aria-label={label}>
        {phases.map((phase) => {
          const filled = phase.status === "done" || phase.status === "late"
            ? 100
            : phase.status === "in_progress" ? Math.round(Math.min(1, Math.max(0.04, phase.elapsed ?? 0)) * 100) : 0;
          return (
            <li
              key={phase.key}
              className="oc-plan-phase"
              data-status={phase.status}
              aria-current={phase.status === "in_progress" || phase.status === "late" ? "step" : undefined}
            >
              <span className="oc-plan-mark" aria-hidden>
                <svg className="oc-plan-bar" viewBox="0 0 100 4" preserveAspectRatio="none">
                  <rect className="oc-plan-bar-fill" x={0} y={0} width={filled} height={4} />
                </svg>
                <span className="oc-plan-node" />
              </span>
              <span className="oc-plan-body">
                <span className="oc-plan-head">
                  <span className="oc-plan-name">{phase.name}</span>
                  <span className="oc-plan-status">{phase.statusText}</span>
                </span>
                <span className="oc-plan-dates">{phase.dates}</span>
                {phase.note && <span className="oc-plan-note">{phase.note}</span>}
              </span>
            </li>
          );
        })}
      </ol>
    </div>
  );
}
