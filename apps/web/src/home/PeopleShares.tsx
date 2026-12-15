import { Text } from "@astryxdesign/core/Text";
import { useQuery } from "@tanstack/react-query";
import type { WorkspaceAccess } from "../api";
import { trainingsQuery } from "../people-register/queries";
import { peopleHref } from "../people-register/route";
import { workspaceHref } from "../routes/paths";
import { StatTile } from "../ui/layout";
import { reachesSection } from "../workspace-session/capabilities";
import { isRoleRestricted } from "../workspace-session/selectors";
import { setupChecklistQuery } from "./setupChecklist";

/** A share as a whole percent that reaches 100 only when every one is done. */
function percent(done: number, total: number) {
  return done >= total ? 100 : Math.floor((done / total) * 100);
}

function ShareTile({ label, done, total, href }: { label: string; done: number; total: number; href?: string }) {
  const share = `${percent(done, total)}%`;
  const count = `${done} of ${total}`;
  const figure = {
    label: <Text>{label}</Text>,
    progress: { label, value: done, max: total, isLabelHidden: true },
    facts: [share, count] as const,
  };
  return href ? <StatTile {...figure} href={href} linkLabel={`${label}: ${share}, ${count}`} /> : <StatTile {...figure} />;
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
 * are complete, each as a share with its count. A figure with nothing assigned, or whose read failed, is left out:
 * the setup checklist names the step that assigns it.
 */
export function usePeopleShareTiles(access: WorkspaceAccess) {
  const acknowledgements = useAcknowledgements(access);
  const training = useTrainingCompletion(access);
  const tiles = [];
  if (acknowledgements && acknowledgements.total > 0) {
    tiles.push(
      <ShareTile key="acknowledgements" label="Policies acknowledged" {...acknowledgements}
        href={isRoleRestricted(access, "policies") ? undefined : workspaceHref("policies")} />,
    );
  }
  if (training && training.total > 0) {
    tiles.push(
      <ShareTile key="training" label="Training completed" {...training}
        href={peopleHref({ tab: "trainings" })} />,
    );
  }
  return tiles;
}
