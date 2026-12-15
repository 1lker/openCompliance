import { Text } from "@astryxdesign/core/Text";
import { useQuery } from "@tanstack/react-query";
import type { WorkspaceAccess } from "../api";
import { myTrainingsQuery } from "../people-register/queries";
import { assignedPolicyProgressQuery } from "./queries";
import { StatTile, TileGrid } from "../ui/layout";
import { views } from "../workspace-nav";

type Progress = { done: number; total: number };

/**
 * A participant's start: how far they are through what the program asks of them, one tile for the policies they must
 * accept and one for their training. A tile shows only once its list has loaded and holds something; the open items
 * themselves are the queue's rows below.
 */
export function ParticipantProgress({ access }: { access: WorkspaceAccess }) {
  const policies = useQuery(assignedPolicyProgressQuery(access));
  const trainings = useQuery({
    ...myTrainingsQuery(access),
    select: (list): Progress => {
      const assigned = list.filter((training) => training.state !== "excluded");
      return { done: assigned.filter((training) => training.state === "complete").length, total: assigned.length };
    },
  });
  const policy = policies.data && policies.data.total > 0 ? policies.data : null;
  const training = trainings.data && trainings.data.total > 0 ? trainings.data : null;
  if (!policy && !training) return null;
  return (
    <TileGrid maxColumns={2} aria-label="Your progress">
      {policy && (
        <StatTile
          href={views["assigned-policies"].href}
          linkLabel={`Policies: ${policy.done} of ${policy.total} accepted`}
          label={<Text weight="medium">Policies</Text>}
          progress={{ label: "Policies accepted", value: policy.done, max: policy.total, isLabelHidden: true }}
          facts={[`${policy.done} of ${policy.total} accepted`]}
        />
      )}
      {training && (
        <StatTile
          label={<Text weight="medium">Training</Text>}
          progress={{ label: "Training complete", value: training.done, max: training.total, isLabelHidden: true }}
          facts={[`${training.done} of ${training.total} complete`]}
        />
      )}
    </TileGrid>
  );
}
