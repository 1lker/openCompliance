import { i18n } from "../i18n";
import { formatCount } from "../ui/format";
import { Link } from "@astryxdesign/core/Link";
import { ProgressBar } from "@astryxdesign/core/ProgressBar";
import { useRouterState } from "@tanstack/react-router";
import { useQuery } from "@tanstack/react-query";
import type { WorkspaceAccess } from "../api";
import { isScopeFailure } from "../framework-packs/useFrameworkPacks";
import { trainingsQuery } from "../people-register/queries";
import { peopleHref } from "../people-register/route";
import { workspaceHref } from "../routes/paths";
import { HomeCard, MeterLine, MeterList } from "../ui/layout";
import { reachesSection } from "../workspace-session/capabilities";
import { isRoleRestricted } from "../workspace-session/selectors";
import { useProfileStep } from "./HomeSetupChecklist";
import { setupChecklistQuery } from "./setupChecklist";
import { openPhase, phaseSteps } from "./setupPhases";

const t = i18n.getFixedT(null, "shell-home");

/** One people figure on Home: how many of the assigned ones are done, and where its register opens. */
export type PeopleShare = { key: string; label: string; done: number; total: number; href?: string };

/** A people figure as its count, never a percentage, which only a framework's readiness shows. */
function countOf(done: number, total: number) {
  return t("home.share", { done: formatCount(done), total: formatCount(total) });
}

/**
 * A people step of the setup checklist, with whether the checklist above shows its count now: Home says a figure once,
 * so it stays here whenever the checklist does not list the step: it is complete, or its compact view shows another
 * phase or leaves the finished step out.
 */
function usePeopleStep(access: WorkspaceAccess, key: "policies_acknowledged" | "training_completed") {
  const byStage = useRouterState({ select: (state) => state.location.hash === "setup-stages" });
  const isRead = access.workspaceId !== "demo" && reachesSection(access, "setupChecklist");
  const checklist = useQuery({ ...setupChecklistQuery(access), enabled: isRead });
  const profile = useProfileStep(access, isRead);
  const steps = checklist.data?.stages.flatMap((stage) => stage.steps) ?? [];
  const step = steps.find((entry) => entry.key === key);
  const counted = step && step.state !== "not_available" ? step : undefined;
  const phase = openPhase(
    (other) => steps.some((entry) => entry.key === other && entry.state === "to_do"),
    Boolean(profile.step?.action),
  );
  const isListed = byStage || (counted?.state === "to_do" && phase !== undefined && phaseSteps(phase).includes(key));
  return {
    step: counted,
    // A failed refresh keeps the checklist's last figures on the page; only a refused read takes them away.
    isInChecklist: Boolean(counted) && !isScopeFailure(checklist.error) && !checklist.data?.complete && isListed,
  };
}

/** Acknowledgements recorded, out of those assigned for a policy revision in force, as the setup checklist counts them. */
function useAcknowledgements(access: WorkspaceAccess) {
  const { step, isInChecklist } = usePeopleStep(access, "policies_acknowledged");
  if (!step || isInChecklist) return undefined;
  return step.counts.reduce((sum, count) => ({ done: sum.done + count.done, total: sum.total + count.total }), { done: 0, total: 0 });
}

/** Completions out of the people each training is assigned to, excluded people left out. */
function useTrainingCompletion(access: WorkspaceAccess) {
  const { isInChecklist } = usePeopleStep(access, "training_completed");
  const trainings = useQuery({
    ...trainingsQuery(access),
    enabled: access.workspaceId !== "demo" && reachesSection(access, "frameworkCounts") && !isRoleRestricted(access, "people"),
  });
  if (isInChecklist) return undefined;
  return trainings.data?.trainings.reduce((sum, training) => ({
    done: sum.done + training.counts.complete,
    total: sum.total + training.counts.assigned - training.counts.excluded,
  }), { done: 0, total: 0 });
}

/**
 * Home's people figures beside readiness: how many policy acknowledgements are recorded and how many assigned trainings
 * are complete, each as a count of the assigned ones. A figure with nothing assigned, or whose read failed, is left out:
 * the setup checklist names the step that assigns it.
 */
export function usePeopleShares(access: WorkspaceAccess): PeopleShare[] {
  const acknowledgements = useAcknowledgements(access);
  const training = useTrainingCompletion(access);
  const shares: PeopleShare[] = [];
  if (acknowledgements && acknowledgements.total > 0) {
    shares.push({
      key: "acknowledgements",
      label: t("home.policiesAcknowledged"),
      ...acknowledgements,
      href: isRoleRestricted(access, "policies") ? undefined : workspaceHref("policies"),
    });
  }
  if (training && training.total > 0) {
    shares.push({ key: "training", label: t("home.trainingCompleted"), ...training, href: peopleHref({ tab: "trainings" }) });
  }
  return shares;
}

/**
 * One people figure as a line of the People card: its name (the link to its register for a member who can open it)
 * with the count of the assigned ones done at the end, then its bar, whose value a screen reader reads as the same
 * count ("6 of 10").
 */
function ShareLine({ share }: { share: PeopleShare }) {
  const count = countOf(share.done, share.total);
  return (
    <MeterLine
      name={share.href ? <Link color="inherit" href={share.href} label={t("home.shareLabel", { label: share.label, text: count })}>{share.label}</Link> : share.label}
      figure={count}
      bar={<ProgressBar label={share.label} value={share.done} max={share.total} isLabelHidden formatValueLabel={countOf} />}
    />
  );
}

/**
 * The people figures `usePeopleShares` read, a line each, in its order, under the name `People`: a part of the
 * Frameworks card, or with `isAlone` a card of its own where that card is not shown. Nothing when none is assigned.
 */
export function PeopleShares({ shares, isAlone = false }: { shares: readonly PeopleShare[]; isAlone?: boolean }) {
  if (shares.length === 0) return null;
  const lines = shares.map((share) => <ShareLine key={share.key} share={share} />);
  if (!isAlone) return <MeterList label={t("nav.people")} heading={t("nav.people")}>{lines}</MeterList>;
  return (
    <HomeCard title={t("nav.people")} level={3}>
      <MeterList label={t("nav.people")}>{lines}</MeterList>
    </HomeCard>
  );
}
