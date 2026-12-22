import { Button } from "@astryxdesign/core/Button";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import type { WorkspaceAccess } from "../api";
import { translate, inlineCount } from "../i18n/auditEngagements";
import { isAuthError, type ApiError } from "../shared/apiError";
import { withRequestTimeout } from "../shared/timeouts";
import { DateField, toDateValue } from "../ui/DateField";
import { DateText } from "../ui/DateText";
import { useActionToast } from "../ui/feedback";
import { FieldPair, FormSection } from "../ui/forms/FormSection";
import { PageFailure, PhasePlan, type PlanPhase } from "../ui/layout";
import type { OutcomeStep } from "../ui/layout/OutcomePanel";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { Region } from "../ui/Region";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { PhaseStatusText } from "../ui/status/PhaseStatusText";
import {
  daysBetween,
  listPhases,
  savePhases,
  type EngagementPhase,
  type EngagementPhases,
  type PhaseDates,
  type PhaseKind,
} from "./phasesTransport";
import { auditEngagementKeys } from "./queries";
import { EngagementApiError, type AuditEngagement } from "./types";

type Assurance = AuditEngagement["assuranceType"];

/**
 * A phase by the name its framework gives it: the observation period of a SOC 2 Type 2, the stage 1, stage 2 or
 * surveillance audit of ISO/IEC 27001, the review of a GDPR review; the other phases are named alike everywhere.
 */
export function phaseName(kind: PhaseKind, assurance: Assurance): string {
  switch (kind) {
    case "planning":
      return translate("plan.planning");
    case "observation":
      return assurance === "soc2_type2" ? translate("plan.observationPeriod") : translate("plan.auditPeriod");
    case "evidence":
      return translate("plan.evidenceCollection");
    case "fieldwork":
      return assurance === "iso27001_stage1" ? translate("plan.stage1Audit")
        : assurance === "iso27001_stage2" ? translate("plan.stage2Audit")
          : assurance === "iso27001_surveillance" ? translate("plan.surveillanceAudit")
            : assurance === "gdpr_review" ? translate("plan.review")
              : translate("plan.fieldwork");
    case "follow_ups":
      return translate("plan.followUps");
    case "report":
      return translate("plan.report");
  }
}

/** Whole days between today and the date the phase's status counts to: its first day while upcoming, else its last. */
export function phaseDays(phase: EngagementPhase, today: string): number {
  return daysBetween(today, phase.status === "upcoming" ? phase.startsOn : phase.endsOn);
}

/** What an open phase still waits for, in one line; nothing for a phase that is done or has nothing counted. */
function phaseNote(phase: EngagementPhase, released: boolean): string | undefined {
  if (phase.status === "done" || phase.status === "upcoming" || phase.status === "no_requests") return undefined;
  const remaining = phase.remaining ?? 0;
  switch (phase.kind) {
    case "planning":
      return translate("plan.notReleasedYet");
    case "evidence":
      return remaining > 0 && phase.total
        ? translate("plan.requestsWaiting", { count: phase.total, waiting: inlineCount(remaining), total: inlineCount(phase.total) })
        : released ? undefined : translate("plan.notReleasedYet");
    case "fieldwork":
      return phase.total
        ? translate("plan.itemsReviewed", { count: phase.total, done: inlineCount(phase.total - remaining), total: inlineCount(phase.total) })
        : released ? translate("plan.noItemsSelected") : translate("plan.notReleasedYet");
    case "follow_ups":
      return remaining > 0 ? translate("plan.followUpsOpen", { count: remaining, value: inlineCount(remaining) }) : undefined;
    case "report":
      return translate("plan.doneWhenClosed");
    case "observation":
      return undefined;
  }
}

function PhaseRange({ phase }: { phase: Pick<EngagementPhase, "startsOn" | "endsOn"> }) {
  if (phase.startsOn === phase.endsOn) return <DateText value={phase.startsOn} />;
  return <><DateText value={phase.startsOn} />{" – "}<DateText value={phase.endsOn} /></>;
}

export function planPhases(plan: EngagementPhases, assurance: Assurance, released: boolean): PlanPhase[] {
  return plan.phases.map((phase) => {
    const days = phaseDays(phase, plan.today);
    const length = daysBetween(phase.startsOn, phase.endsOn) + 1;
    return {
      key: phase.kind,
      name: phaseName(phase.kind, assurance),
      dates: <PhaseRange phase={phase} />,
      status: phase.status,
      statusText: <PhaseStatusText state={phase.status} days={days} isRunning={plan.open} />,
      note: plan.open ? phaseNote(phase, released) : undefined,
      elapsed: phase.status === "in_progress" ? (daysBetween(phase.startsOn, plan.today) + 1) / length : undefined,
    };
  });
}

function EditDatesDrawer({ access, engagement, plan, isOpen, onClose, onSaved, onAuthFailure }: {
  access: WorkspaceAccess;
  engagement: AuditEngagement;
  plan: EngagementPhases;
  isOpen: boolean;
  onClose: () => void;
  onSaved: (plan: EngagementPhases) => void;
  onAuthFailure: (error?: ApiError) => void;
}) {
  const { t: auditT } = useTranslation("audit-engagements");
  const initial = (): PhaseDates[] => plan.phases.map(({ kind, startsOn, endsOn }) => ({ kind, startsOn, endsOn }));
  const [dates, setDates] = useState(initial);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [submitted, setSubmitted] = useState(false);
  const controller = useRef<AbortController | null>(null);
  useEffect(() => () => controller.current?.abort(), []);
  const [openKey, setOpenKey] = useState(isOpen);
  if (openKey !== isOpen) {
    setOpenKey(isOpen);
    if (isOpen) {
      setDates(initial());
      setError("");
      setSubmitted(false);
    }
  }
  const isDirty = dates.some((phase, index) =>
    phase.startsOn !== plan.phases[index]?.startsOn || phase.endsOn !== plan.phases[index]?.endsOn);
  // The first thing wrong with each phase: its own range first, then its place after the phase before it.
  const problems = dates.map((phase, index) => {
    if (!phase.startsOn || !phase.endsOn) return auditT("plan.enterBothDates");
    if (phase.endsOn < phase.startsOn) return auditT("plan.endBeforeStart");
    const before = dates[index - 1];
    if (before?.startsOn && phase.startsOn < before.startsOn) {
      return auditT("plan.startsBeforePrevious", { phase: phaseName(before.kind, engagement.assuranceType) });
    }
    return undefined;
  });
  const firstProblem = problems.find(Boolean);

  function change(index: number, field: "startsOn" | "endsOn", value: string) {
    setDates((current) => current.map((phase, at) => (at === index ? { ...phase, [field]: value } : phase)));
    setError("");
  }

  async function submit() {
    setSubmitted(true);
    if (busy || firstProblem) return;
    controller.current?.abort();
    const current = new AbortController();
    controller.current = current;
    setBusy(true);
    setError("");
    try {
      const saved = await savePhases(access, engagement.id, dates, withRequestTimeout(current.signal));
      if (current.signal.aborted) return;
      onSaved(saved);
    } catch (failure: unknown) {
      if (current.signal.aborted) return;
      if (isAuthError(failure)) {
        onAuthFailure(failure);
        return;
      }
      const code = failure instanceof EngagementApiError ? failure.code : undefined;
      setError(code === "engagement_closed" ? auditT("plan.closedCannotChange") : auditT("plan.couldNotSave"));
    } finally {
      if (!current.signal.aborted) setBusy(false);
    }
  }

  return (
    <FormDrawer
      isOpen={isOpen}
      title={auditT("plan.editDates")}
      subtitle={engagement.title}
      size="wide"
      onClose={onClose}
      onSubmit={() => void submit()}
      submitLabel={auditT("plan.saveDates")}
      isSubmitting={busy}
      isDirty={isDirty}
      disabledReason={submitted ? firstProblem : undefined}
      error={error || undefined}
    >
      {dates.map((phase, index) => (
        <FormSection key={phase.kind} title={phaseName(phase.kind, engagement.assuranceType)}>
          <FieldPair>
            <DateField
              label={auditT("plan.firstDay")}
              value={toDateValue(phase.startsOn)}
              onChange={(value) => change(index, "startsOn", value ?? "")}
              isDisabled={busy}
              isRequired
            />
            <DateField
              label={auditT("plan.lastDay")}
              value={toDateValue(phase.endsOn)}
              onChange={(value) => change(index, "endsOn", value ?? "")}
              isDisabled={busy}
              isRequired
              status={submitted && problems[index] ? { type: "error", message: problems[index] } : undefined}
            />
          </FieldPair>
        </FormSection>
      ))}
    </FormDrawer>
  );
}

/**
 * The engagement's plan as the server counts it. The statuses come from the engagement's work, so its counts are part
 * of the key: a release, a review or an answer read by the page reads the plan again.
 */
export function useEngagementPlan(access: WorkspaceAccess, engagement: AuditEngagement, onAuthFailure: (error?: ApiError) => void) {
  const plan = useQuery({
    queryKey: [
      ...auditEngagementKeys.phases(access, engagement.id),
      engagement.state, engagement.itemsToReview, engagement.openFollowUps ?? 0,
    ],
    queryFn: ({ signal }) => listPhases(engagement.id, withRequestTimeout(signal)),
    placeholderData: (previous) => previous,
  });
  useEffect(() => {
    if (plan.error && isAuthError(plan.error)) onAuthFailure(plan.error);
  }, [plan.error, onAuthFailure]);
  return plan;
}

const STEP_STATES = { done: "done", in_progress: "now", late: "late", upcoming: "todo", no_requests: "todo" } as const;

/**
 * The plan as the steps of the record's outcome panel: each phase with the day that matters to it, its first while it
 * is ahead and its last otherwise, and what it waits for. `targetOf` says where the work of a phase is.
 */
export function planOutcomeSteps(
  plan: EngagementPhases,
  engagement: Pick<AuditEngagement, "assuranceType" | "releasedAt">,
  targetOf: (kind: PhaseKind) => OutcomeStep["target"],
): OutcomeStep[] {
  return plan.phases.map((phase) => {
    const days = Math.abs(phaseDays(phase, plan.today));
    const waits = plan.open ? phaseNote(phase, Boolean(engagement.releasedAt)) : undefined;
    return {
      key: phase.kind,
      label: phaseName(phase.kind, engagement.assuranceType),
      state: STEP_STATES[phase.status],
      date: phase.status === "upcoming" ? phase.startsOn : phase.endsOn,
      note: !plan.open ? (phase.status === "done" ? undefined : translate("plan.notDone"))
        : phase.status === "late" ? translate("plan.late", { count: days, value: inlineCount(days) })
          : phase.status === "no_requests" ? translate("plan.noRequests")
            : phase.status === "upcoming" ? (days === 0 ? translate("plan.startsToday") : translate("plan.startsIn", { count: days, value: inlineCount(days) }))
              : phase.status === "in_progress"
                ? waits ?? (days === 0 ? translate("plan.endsToday") : translate("plan.left", { count: days, value: inlineCount(days) }))
                : undefined,
      target: targetOf(phase.kind),
    };
  });
}

/** Moves the plan's dates, from the end of its steps: a program manager, while the engagement is open. */
export function EditPlanDates({ access, engagement, plan, onAuthFailure }: {
  access: WorkspaceAccess;
  engagement: AuditEngagement;
  plan: EngagementPhases;
  onAuthFailure: (error?: ApiError) => void;
}) {
  const { t: auditT } = useTranslation("audit-engagements");
  const toast = useActionToast();
  const queryClient = useQueryClient();
  const [editing, setEditing] = useState(false);
  return (
    <>
      <Button label={auditT("plan.editDates")} variant="secondary" onClick={() => setEditing(true)} />
      <EditDatesDrawer
        access={access}
        engagement={engagement}
        plan={plan}
        isOpen={editing}
        onClose={() => setEditing(false)}
        onAuthFailure={onAuthFailure}
        onSaved={(saved) => {
          queryClient.setQueriesData({ queryKey: auditEngagementKeys.phases(access, engagement.id) }, saved);
          setEditing(false);
          toast.done(auditT("plan.datesSaved"));
        }}
      />
    </>
  );
}

/**
 * The whole plan on the engagement's details (DESIGN.md "Phase plans"): every phase with its first and last day, each
 * marked done by the engagement's own work, in progress, late or still ahead on the server's day.
 */
export default function EngagementPlan({ access, engagement, onAuthFailure }: {
  access: WorkspaceAccess;
  engagement: AuditEngagement;
  onAuthFailure: (error?: ApiError) => void;
}) {
  const { t: auditT } = useTranslation("audit-engagements");
  const plan = useEngagementPlan(access, engagement, onAuthFailure);
  return (
    <Region title={auditT("plan.title")} headingId="engagement-plan-heading" level={2}>
      {plan.isPending && <RegionSkeleton label={auditT("plan.loading")} rows={2} />}
      {plan.isError && !plan.data && (
        <PageFailure kind="load" title={auditT("plan.couldNotLoad")} onRetry={() => void plan.refetch()} />
      )}
      {plan.data && (
        <PhasePlan
          label={auditT("plan.title")}
          phases={planPhases(plan.data, engagement.assuranceType, Boolean(engagement.releasedAt))}
        />
      )}
    </Region>
  );
}
