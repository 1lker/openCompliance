import { Button } from "@astryxdesign/core/Button";
import type { MoreMenuProps } from "@astryxdesign/core/MoreMenu";
import { useTranslation } from "react-i18next";
import { PageHeaderMenu } from "../ui/layout";

type ScheduledHeaderProps = {
  run: { label: string; loading: boolean; disabled: boolean; start: () => void };
  schedule: {
    enabled: boolean;
    editDisabled: boolean;
    disableDisabled: boolean;
    edit: () => void;
    disable: () => void;
  };
  label: string;
  beforeSchedule?: MoreMenuProps["items"];
  items: MoreMenuProps["items"];
  divideSchedule?: boolean;
};

/** Keep custom actions on their original side of the schedule commands. */
export function ScheduledHeader({ run, schedule, label, beforeSchedule = [], items, divideSchedule = true }: ScheduledHeaderProps) {
  const { t } = useTranslation("evidence-connectors");
  return (
    <>
      {!schedule.enabled && (
        <Button
          label={t("providers.common.enableSchedule")}
          variant="secondary"
          isDisabled={schedule.editDisabled}
          onClick={schedule.edit}
        />
      )}
      <Button
        label={run.label}
        variant="secondary"
        isLoading={run.loading}
        isDisabled={run.disabled}
        onClick={run.start}
      />
      <PageHeaderMenu
        label={label}
        items={[
          ...beforeSchedule,
          ...(schedule.enabled ? [
            { label: t("providers.common.editSchedule"), isDisabled: schedule.editDisabled, onClick: schedule.edit },
            { label: t("providers.common.disableSchedule"), isDisabled: schedule.disableDisabled, onClick: schedule.disable },
            ...(divideSchedule ? [{ type: "divider" as const }] : []),
          ] : []),
          ...items,
        ]}
      />
    </>
  );
}
