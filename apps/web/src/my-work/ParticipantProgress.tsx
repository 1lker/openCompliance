import { ProgressBar } from "@astryxdesign/core/ProgressBar";
import { useQuery } from "@tanstack/react-query";
import type { WorkspaceAccess } from "../api";
import { deviceKey, type PostureDevice } from "../people-register/devicesTransport";
import { myDevicesQuery, myTrainingsQuery } from "../people-register/queries";
import type { Assignment } from "../policy-acknowledgements/transport";
import { formatCount } from "../ui/format";
import { ActionLink, HomeCard, ListRow, MeterLine, MeterList, Rows } from "../ui/layout";
import { StatusMark } from "../ui/status/StatusMark";
import { views } from "../workspace-nav";
import { assignedPolicyProgressQuery } from "./queries";

type Progress = { done: number; total: number };

export type ParticipantProgressState = {
  /** Show the queue and progress together once all three reads settle. */
  isSettled: boolean;
  policy: (Progress & { pending: Assignment[] }) | null;
  training: Progress | null;
  devices: PostureDevice[];
};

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
  const devices = useQuery({
    ...myDevicesQuery(access),
    enabled,
    refetchOnWindowFocus: false,
    meta: { shellBackground: true },
  });
  return {
    isSettled: !enabled || (!policies.isPending && !trainings.isPending && !devices.isPending),
    policy: policies.data && policies.data.total > 0 ? policies.data : null,
    training: trainings.data && trainings.data.total > 0 ? trainings.data : null,
    devices: devices.data?.devices ?? [],
  };
}

function ProgressLine({ name, count }: { name: string; count: Progress }) {
  return (
    <MeterLine
      name={name}
      figure={formatCount(count.done) + " of " + formatCount(count.total)}
      bar={<ProgressBar label={name} isLabelHidden value={count.done} max={count.total} />}
    />
  );
}

export function ParticipantProgress({ progress }: { progress: ParticipantProgressState }) {
  const { policy, training, devices } = progress;
  return (
    <>
      {(policy || training) && (
        <HomeCard
          title="Your progress"
          footer={policy && <ActionLink href={views["assigned-policies"].href} label="All assigned policies" />}
        >
          <MeterList label="Your progress">
            {policy && <ProgressLine name="Policies acknowledged" count={policy} />}
            {training && <ProgressLine name="Training completed" count={training} />}
          </MeterList>
        </HomeCard>
      )}
      {devices.length > 0 && (
        <HomeCard title="Your devices">
          <Rows aria-label="Your devices">
            {devices.map((device) => (
              <ListRow
                key={deviceKey(device)}
                title={device.name ?? device.serialNumber ?? "Unnamed device"}
                meta={device.sourceComplete ? device.source : device.source + " · Last sync incomplete"}
                status={device.standing === "meets" ? <StatusMark form="done" label="Encrypted" />
                  : device.standing === "attention" ? <StatusMark form="attention" label="Not encrypted" />
                  : <StatusMark form="plain" label="Not reported" />}
              />
            ))}
          </Rows>
        </HomeCard>
      )}
    </>
  );
}
