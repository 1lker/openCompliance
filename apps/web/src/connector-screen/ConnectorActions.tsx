import type { ReactNode } from "react";
import { Button } from "@astryxdesign/core/Button";
import type { MoreMenuProps } from "@astryxdesign/core/MoreMenu";
import { connectorText as t } from "../connectors/connectorText";
import { PageHeaderMenu } from "../ui/layout";

export type ConnectorActions = {
  /** A provider supplies the command and permissions. The page owns its visual priority. */
  primary?: { label: string; loading?: boolean; disabled?: boolean; start: () => void };
  secondary?: ReactNode;
  schedule?: {
    labels?: { enable: string; edit: string; disable: string };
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

/** PageHeader inspects the fragment to order full-width phone actions and keyboard focus. */
export function connectorActions({
  primary, secondary, schedule, label, beforeSchedule = [], items, divideSchedule = true,
}: ConnectorActions) {
  const menu = [
    ...beforeSchedule,
    ...(schedule?.enabled ? [
      { label: schedule.labels?.edit ?? t("providers.common.editSchedule"), isDisabled: schedule.editDisabled, onClick: schedule.edit },
      { label: schedule.labels?.disable ?? t("providers.common.disableSchedule"), isDisabled: schedule.disableDisabled, onClick: schedule.disable },
      ...(divideSchedule && items.length ? [{ type: "divider" as const }] : []),
    ] : []),
    ...items,
  ];
  return (
    <>
      {secondary}
      {schedule && !schedule.enabled && (
        <Button
          label={schedule.labels?.enable ?? t("providers.common.enableSchedule")}
          variant="secondary"
          isDisabled={schedule.editDisabled}
          onClick={schedule.edit}
        />
      )}
      {primary && (
        <Button
          label={primary.label}
          variant="primary"
          isLoading={primary.loading}
          isDisabled={primary.disabled}
          onClick={primary.start}
        />
      )}
      {menu.length > 0 && <PageHeaderMenu label={label} items={menu} />}
    </>
  );
}
