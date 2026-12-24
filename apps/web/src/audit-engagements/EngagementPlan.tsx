import { Button } from "@astryxdesign/core/Button";
import { Text } from "@astryxdesign/core/Text";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useMemo, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import type { WorkspaceAccess } from "../api";
import { translate, inlineCount } from "../i18n/auditEngagements";
import { isAuthError, type ApiError } from "../shared/apiError";
import type { SavedChange, SavedField } from "../shared/savedChanges";
import { withRequestTimeout } from "../shared/timeouts";
import { DateField, toDateValue } from "../ui/DateField";
import { DateText } from "../ui/DateText";
import { useActionToast } from "../ui/feedback";
import { FieldPair, FormSection } from "../ui/forms/FormSection";
import { SavedChangesNotice } from "../ui/forms/SavedChangesNotice";
import { useNewerRecord } from "../ui/forms/useNewerRecord";
import { PageFailure, PhasePlan, TightStack, type PlanPhase } from "../ui/layout";
import type { OutcomeStep } from "../ui/layout/OutcomePanel";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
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

type PlannedEngagement = Pick<AuditEngagement, "assuranceType" | "releasedAt" | "completedAt" | "revokedAt">;

/** The phase's dates. One that had not begun when the engagement closed has its dates as a plan only, and says so. */
function PhaseRange({ phase, engagement }: { phase: Pick<EngagementPhase, "startsOn" | "endsOn">; engagement: PlannedEngagement }) {
  const closedAt = engagement.completedAt ?? engagement.revokedAt;
  const range = phase.startsOn === phase.endsOn
    ? <DateText value={phase.startsOn} />
    : <><DateText value={phase.startsOn} />{" – "}<DateText value={phase.endsOn} /></>;
  return closedAt && phase.startsOn > new Date(closedAt).toISOString().slice(0, 10) ? <>{translate("plan.planned")} {range}</> : range;
}

/**
 * Where a phase stands. Closing the engagement ends its report and leaves no follow-up open, which is all the closed
 * plan knows of them: no report is recorded here, so neither reads `Done`.
 */
function PhaseStanding({ plan, phase }: { plan: EngagementPhases; phase: EngagementPhase }) {
  const doneLabel = plan.open ? undefined
    : phase.kind === "report" ? translate("plan.engagementClosed")
      : phase.kind === "follow_ups" ? translate("plan.noneOpen") : undefined;
  return <PhaseStatusText state={phase.status} days={phaseDays(phase, plan.today)} isRunning={plan.open} doneLabel={doneLabel} />;
}

export function planPhases(plan: EngagementPhases, engagement: PlannedEngagement): PlanPhase[] {
  return plan.phases.map((phase) => {
    const length = daysBetween(phase.startsOn, phase.endsOn) + 1;
    return {
      key: phase.kind,
      name: phaseName(phase.kind, engagement.assuranceType),
      dates: <PhaseRange phase={phase} engagement={engagement} />,
      status: phase.status,
      statusText: <PhaseStanding plan={plan} phase={phase} />,
      note: plan.open ? phaseNote(phase, Boolean(engagement.releasedAt)) : undefined,
      elapsed: phase.status === "in_progress" ? (daysBetween(phase.startsOn, plan.today) + 1) / length : undefined,
    };
  });
}

/** A date of the plan in the drawer: the phase and which end of it. */
type DateKey = `${PhaseKind}.${"startsOn" | "endsOn"}`;
type DateValues = Partial<Record<DateKey, string>>;

function EditDatesDrawer({ access, engagement, plan, onStale, onClose, onSaved, onAuthFailure }: {
  access: WorkspaceAccess;
  engagement: AuditEngagement;
  plan: EngagementPhases;
  /** The dates changed since the drawer opened: reads the plan again beneath it, and settles either way. */
  onStale: () => Promise<unknown>;
  onClose: () => void;
  onSaved: (plan: EngagementPhases) => void;
  onAuthFailure: (error?: ApiError) => void;
}) {
  const { t: auditT } = useTranslation("audit-engagements");
  const read: PhaseDates[] = plan.phases.map(({ kind, startsOn, endsOn }) => ({ kind, startsOn, endsOn }));
  const valuesOf = (): DateValues =>
    Object.fromEntries(read.flatMap(({ kind, startsOn, endsOn }) => [[`${kind}.startsOn`, startsOn], [`${kind}.endsOn`, endsOn]]));
  const [values, setValues] = useState(valuesOf);
  const dates = read.map((phase): PhaseDates => ({
    kind: phase.kind,
    startsOn: values[`${phase.kind}.startsOn`] ?? phase.startsOn,
    endsOn: values[`${phase.kind}.endsOn`] ?? phase.endsOn,
  }));
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  /** The dates a save was refused over; the notice takes this message's place once the newer ones are read. */
  const [refusedOver, setRefusedOver] = useState<string>();
  const [submitted, setSubmitted] = useState(false);
  const controller = useRef<AbortController | null>(null);
  useEffect(() => () => controller.current?.abort(), []);
  const revision = JSON.stringify(read);
  const dateLabel = (kind: PhaseKind, field: "startsOn" | "endsOn") =>
    `${phaseName(kind, engagement.assuranceType)} · ${auditT(field === "startsOn" ? "plan.firstDay" : "plan.lastDay")}`;
  const newer = useNewerRecord<DateValues>({
    record: { revision },
    valuesOf,
    draft: values,
    fields: read.flatMap(({ kind }) => (["startsOn", "endsOn"] as const).map((field): SavedField<DateValues> => {
      const key: DateKey = `${kind}.${field}`;
      return {
        key,
        label: dateLabel(kind, field),
        show: (shown) => (shown[key] ? <DateText value={shown[key]} /> : auditT("notSet")),
      };
    })),
    apply: setValues,
    isBusy: busy,
    hasError: error !== "",
    resend: () => void submit(),
  });
  // A phase whose two dates both moved, neither touched here, reads as one line: a plan can move as a whole. Kept
  // between renders, because a new list moves focus to the notice.
  const changes = useMemo(() => newer.changes.flatMap((item): SavedChange[] => {
    const phase = read.find(({ kind }) => item.label === dateLabel(kind, "startsOn") || item.label === dateLabel(kind, "endsOn"));
    const pair = phase && newer.changes.filter(({ label }) =>
      label === dateLabel(phase.kind, "startsOn") || label === dateLabel(phase.kind, "endsOn"));
    const [first, last] = pair ?? [];
    if (!phase || !first || !last || first.yours !== undefined || last.yours !== undefined) return [item];
    return item === first
      ? [{ label: phaseName(phase.kind, engagement.assuranceType), saved: <>{first.saved}{" – "}{last.saved}</> }]
      : [];
  }), [newer.changes]);
  const isDirty = JSON.stringify(dates) !== revision;
  // The first thing wrong with each phase, on the date it is about: its own range first, then its place after the phases
  // before it. Planning and the observation period start in either order, as the server allows.
  const problems = dates.map((phase, index): { field: "startsOn" | "endsOn"; message: string } | undefined => {
    if (!phase.startsOn || !phase.endsOn) {
      return { field: phase.startsOn ? "endsOn" : "startsOn", message: auditT("plan.enterBothDates") };
    }
    if (phase.endsOn < phase.startsOn) return { field: "endsOn", message: auditT("plan.endBeforeStart") };
    const before = dates.slice(0, index).find((earlier) => phase.startsOn < earlier.startsOn
      && !(earlier.kind === "planning" && phase.kind === "observation"));
    return before && {
      field: "startsOn",
      message: auditT("plan.startsBeforePrevious", { phase: phaseName(before.kind, engagement.assuranceType) }),
    };
  });
  const firstProblem = problems.find(Boolean)?.message;
  const statusOf = (index: number, field: "startsOn" | "endsOn") => {
    const problem = problems[index];
    return submitted && problem?.field === field ? { type: "error" as const, message: problem.message } : undefined;
  };

  function change(kind: PhaseKind, field: "startsOn" | "endsOn", value: string) {
    setValues((current) => ({ ...current, [`${kind}.${field}`]: value }));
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
    setRefusedOver(undefined);
    newer.onSave();
    try {
      const saved = await savePhases(access, engagement.id, read, dates, withRequestTimeout(current.signal));
      if (current.signal.aborted) return;
      onSaved(saved);
    } catch (failure: unknown) {
      if (current.signal.aborted) return;
      if (isAuthError(failure)) {
        onAuthFailure(failure);
        return;
      }
      const code = failure instanceof EngagementApiError ? failure.code : undefined;
      if (code === "revision_changed") {
        setRefusedOver(revision);
        await onStale();
        return;
      }
      setError(code === "engagement_closed" ? auditT("plan.closedCannotChange") : auditT("plan.couldNotSave"));
    } finally {
      if (!current.signal.aborted) setBusy(false);
    }
  }

  return (
    <FormDrawer
      title={auditT("plan.editDates")}
      subtitle={engagement.title}
      size="wide"
      onClose={onClose}
      onSubmit={() => void submit()}
      submitLabel={auditT("plan.saveDates")}
      isSubmitting={busy}
      isDirty={isDirty}
      error={error || (refusedOver === revision ? auditT("shell-home:savedChanges.decideAgain") : undefined)}
    >
      {changes.length > 0 && <SavedChangesNotice changes={changes} />}
      {dates.map((phase, index) => (
        <FormSection key={phase.kind} title={phaseName(phase.kind, engagement.assuranceType)}>
          <FieldPair>
            <DateField
              label={auditT("plan.firstDay")}
              value={toDateValue(phase.startsOn)}
              onChange={(value) => change(phase.kind, "startsOn", value ?? "")}
              isDisabled={busy}
              isRequired
              status={statusOf(index, "startsOn")}
            />
            <DateField
              label={auditT("plan.lastDay")}
              value={toDateValue(phase.endsOn)}
              onChange={(value) => change(phase.kind, "endsOn", value ?? "")}
              isDisabled={busy}
              isRequired
              status={statusOf(index, "endsOn")}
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
 * The plan as the steps of the record's outcome panel: each phase with its first and last day, its status in the same
 * form as in the whole plan, and what it waits for. `targetOf` says where the work of a phase is.
 */
export function planOutcomeSteps(
  plan: EngagementPhases,
  engagement: PlannedEngagement,
  targetOf: (kind: PhaseKind) => OutcomeStep["target"],
): OutcomeStep[] {
  return plan.phases.map((phase) => {
    const waits = plan.open ? phaseNote(phase, Boolean(engagement.releasedAt)) : undefined;
    return {
      key: phase.kind,
      label: phaseName(phase.kind, engagement.assuranceType),
      state: STEP_STATES[phase.status],
      note: (
        <TightStack>
          <Text type="supporting" color="secondary"><PhaseRange phase={phase} engagement={engagement} /></Text>
          <PhaseStanding plan={plan} phase={phase} />
          {waits && <Text type="supporting" color="secondary">{waits}</Text>}
        </TightStack>
      ),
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
      <OverlayPresence value={editing}>
        <EditDatesDrawer
          access={access}
          engagement={engagement}
          plan={plan}
          onStale={() => queryClient.invalidateQueries({ queryKey: auditEngagementKeys.phases(access, engagement.id) })}
          onClose={() => setEditing(false)}
          onAuthFailure={onAuthFailure}
          onSaved={(saved) => {
            queryClient.setQueriesData({ queryKey: auditEngagementKeys.phases(access, engagement.id) }, saved);
            setEditing(false);
            toast.done(auditT("plan.datesSaved"));
          }}
        />
      </OverlayPresence>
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
          phases={planPhases(plan.data, engagement)}
        />
      )}
    </Region>
  );
}
