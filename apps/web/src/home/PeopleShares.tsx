import { Link } from "@astryxdesign/core/Link";
import { ProgressBar } from "@astryxdesign/core/ProgressBar";
import { useQuery } from "@tanstack/react-query";
import type { WorkspaceAccess } from "../api";
import { trainingsQuery } from "../people-register/queries";
import { peopleHref } from "../people-register/route";
import { workspaceHref } from "../routes/paths";
import { HomeCard, MeterLine, MeterList } from "../ui/layout";
import { reachesSection } from "../workspace-session/capabilities";
import { isRoleRestricted } from "../workspace-session/selectors";
import { setupChecklistQuery } from "./setupChecklist";

/** One people figure on Home: how many of the assigned ones are done, and where its register opens. */
export type PeopleShare = { key: string; label: string; done: number; total: number; href?: string };

/** A people figure as its count, never a percentage, which only a framework's readiness shows. */
function countOf(done: number, total: number) {
  return `${done} of ${total}`;
}

/** Acknowledgements recorded, out of those assigned for a policy revision in force, as the setup checklist counts them. */
function useAcknowledgements(access: WorkspaceAccess) {
  const checklist = useQuery({
    ...setupChecklistQuery(access),
    enabled: access.workspaceId !== "demo" && reachesSection(access, "setupChecklist"),
  });
  const step = checklist.data?.stages.flatMap((stage) => stage.steps).find((entry) => entry.key === "policies_acknowledged");
  if (!step || step.state === "not_available") return undefined;
  return step.counts.reduce((sum, count) => ({ done: sum.done + count.done, total: sum.total + count.total }), { done: 0, total: 0 });
}

/** Completions out of the people each training is assigned to, excluded people left out. */
function useTrainingCompletion(access: WorkspaceAccess) {
  const trainings = useQuery({
    ...trainingsQuery(access),
    enabled: access.workspaceId !== "demo" && reachesSection(access, "frameworkCounts") && !isRoleRestricted(access, "people"),
  });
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
      label: "Policies acknowledged",
      ...acknowledgements,
      href: isRoleRestricted(access, "policies") ? undefined : workspaceHref("policies"),
    });
  }
  if (training && training.total > 0) {
    shares.push({ key: "training", label: "Training completed", ...training, href: peopleHref({ tab: "trainings" }) });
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
      name={share.href ? <Link color="inherit" href={share.href} label={`${share.label}: ${count}`}>{share.label}</Link> : share.label}
      figure={count}
      bar={<ProgressBar label={share.label} value={share.done} max={share.total} isLabelHidden formatValueLabel={countOf} />}
    />
  );
}

/** The people figures `usePeopleShares` read, as one card, a line each, in its order; nothing when none is assigned. */
export function PeopleShares({ shares }: { shares: readonly PeopleShare[] }) {
  if (shares.length === 0) return null;
  return (
    <HomeCard title="People" level={3}>
      <MeterList label="People">{shares.map((share) => <ShareLine key={share.key} share={share} />)}</MeterList>
    </HomeCard>
  );
}
