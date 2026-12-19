import { Button } from "@astryxdesign/core/Button";
import type { MoreMenuProps } from "@astryxdesign/core/MoreMenu";
import { connectorText as t } from "../connectors/connectorText";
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

/** Return a fragment so PageHeader can find the buttons and fold them into the menu on narrow screens. */
export function scheduledHeader({ run, schedule, label, beforeSchedule = [], items, divideSchedule = true }: ScheduledHeaderProps) {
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
