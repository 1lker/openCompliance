import { useTranslation } from "react-i18next";
import { ProgressBar } from "@astryxdesign/core/ProgressBar";
import { useQuery } from "@tanstack/react-query";
import type { WorkspaceAccess } from "../api";
import { UnmetSettingsMark, unmetSettings } from "../people-register/deviceSettings";
import { deviceKey, type PostureDevice } from "../people-register/devicesTransport";
import { myDevicesQuery, myTrainingsQuery } from "../people-register/queries";
import type { Assignment } from "../policy-acknowledgements/transport";
import { formatCount } from "../ui/format";
import { ActionLink, HomeCard, InlineFacts, ListRow, MeterLine, MeterList, Rows } from "../ui/layout";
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
  const { t } = useTranslation("workspace-admin");
  return (
    <MeterLine
      name={name}
      figure={t("myWork.progress.completed", { done: formatCount(count.done), total: formatCount(count.total) })}
      bar={<ProgressBar label={name} isLabelHidden value={count.done} max={count.total} />}
    />
  );
}

/** A device's second line: its manager and, when several settings are not met, each of them, since this card opens no panel. */
function deviceFacts(device: PostureDevice, source: string): string[] {
  const unmet = unmetSettings(device);
  return unmet.length > 1 ? [source, ...unmet] : [source];
}

export function ParticipantProgress({ progress }: { progress: ParticipantProgressState }) {
  const { t } = useTranslation("workspace-admin");
  const { policy, training, devices } = progress;
  return (
    <>
      {(policy || training) && (
        <HomeCard
          title={t("myWork.progress.yourProgress")}
          footer={policy && <ActionLink href={views["assigned-policies"].href} label={t("myWork.progress.assigned")} />}
        >
          <MeterList label={t("myWork.progress.yourProgress")}>
            {policy && <ProgressLine name={t("myWork.progress.acknowledged")} count={policy} />}
            {training && <ProgressLine name={t("myWork.progress.training")} count={training} />}
          </MeterList>
        </HomeCard>
      )}
      {devices.length > 0 && (
        <HomeCard title={t("myWork.progress.devices")}>
          <Rows aria-label={t("myWork.progress.devices")}>
            {devices.map((device) => (
              <ListRow
                key={deviceKey(device)}
                wrapMeta
                title={device.name ?? device.serialNumber ?? t("myWork.progress.unnamed")}
                meta={<InlineFacts items={deviceFacts(device, device.sourceComplete ? device.source : t("myWork.progress.incomplete", { source: device.source }))} />}
                status={device.standing === "attention" ? <UnmetSettingsMark device={device} />
                  : device.diskEncrypted && device.sourceComplete ? <StatusMark form="done" label={t("myWork.progress.encrypted")} />
                  : <StatusMark form="plain" label={t("myWork.progress.notReported")} />}
              />
            ))}
          </Rows>
        </HomeCard>
      )}
    </>
  );
}
