import { Text } from "@astryxdesign/core/Text";
import { useQuery } from "@tanstack/react-query";
import type { WorkspaceAccess } from "../api";
import { myTrainingsQuery } from "../people-register/queries";
import { assignedPolicyProgressQuery } from "./queries";
import { Region, StatTile, TileGrid } from "../ui/layout";
import { views } from "../workspace-nav";

type Progress = { done: number; total: number };

export type ParticipantProgressState = {
  /** Both reads have answered, or failed: the page may show the tiles and the queue together. */
  isSettled: boolean;
  policy: Progress | null;
  training: Progress | null;
};

/**
 * How far a participant is through what the program asks of them: the policies they must accept and their training.
 * A count is null while it loads, when its read failed, or when it holds nothing. Both reads follow the queue's
 * refetch policy, so the tiles and the rows under them change together.
 */
export function useParticipantProgress(access: WorkspaceAccess, enabled: boolean): ParticipantProgressState {
  const policies = useQuery({ ...assignedPolicyProgressQuery(access), enabled, refetchOnWindowFocus: false });
  const trainings = useQuery({
    ...myTrainingsQuery(access),
    enabled,
    refetchOnWindowFocus: false,
    meta: { shellBackground: true },
    select: (list): Progress => {
      const assigned = list.filter((training) => training.state !== "excluded");
      return { done: assigned.filter((training) => training.state === "complete").length, total: assigned.length };
    },
  });
  return {
    isSettled: !enabled || (!policies.isPending && !trainings.isPending),
    policy: policies.data && policies.data.total > 0 ? policies.data : null,
    training: trainings.data && trainings.data.total > 0 ? trainings.data : null,
  };
}

/** A participant's progress tiles, in their own region above the queue; nothing when neither count holds anything. */
export function ParticipantProgress({ progress }: { progress: ParticipantProgressState }) {
  const { policy, training } = progress;
  if (!policy && !training) return null;
  return (
    <Region title="Your progress">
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
    </Region>
  );
}
