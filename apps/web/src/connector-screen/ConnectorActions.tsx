import type { ReactNode } from "react";
import { Button } from "@astryxdesign/core/Button";
import type { MoreMenuProps } from "@astryxdesign/core/MoreMenu";
import { connectorText as t } from "../connectors/connectorText";
import { PageHeaderMenu } from "../ui/layout";

export type ConnectorActions = {
  /** A provider supplies the command and permissions. The page owns its visual priority. */
  primary?: { label: string; loading?: boolean; disabled?: boolean; start: () => void } | { label: string; href: string };
  secondary?: ReactNode;
  schedule?: {
    labels?: { enable: string; edit: string; disable: string };
    enabled: boolean;
    editDisabled: boolean;
    disableDisabled: boolean;
    edit: () => void;
    disable: () => void;
  };
  /** Standard connection controls. Providers with a distinct grant flow supply their own menu items. */
  lifecycle?: {
    labels?: { reconnect: string; disconnect: string };
    disconnected: boolean;
    busy: boolean;
    reconnect: () => void;
    confirmDisconnect: () => void;
    removal: MoreMenuProps["items"];
  };
  label: string;
  beforeSchedule?: MoreMenuProps["items"];
  items: MoreMenuProps["items"];
  divideSchedule?: boolean;
};

/** PageHeader inspects the fragment to order full-width phone actions and keyboard focus. */
export function connectorActions({
  primary, secondary, schedule, lifecycle, label, beforeSchedule = [], items, divideSchedule = true,
}: ConnectorActions) {
  const menu: Array<MoreMenuProps["items"][number]> = [
    ...beforeSchedule,
    ...(schedule?.enabled ? [
      { label: schedule.labels?.edit ?? t("providers.common.editSchedule"), isDisabled: schedule.editDisabled, onClick: schedule.edit },
      { label: schedule.labels?.disable ?? t("providers.common.disableSchedule"), isDisabled: schedule.disableDisabled, onClick: schedule.disable },
      ...(divideSchedule && items.length ? [{ type: "divider" as const }] : []),
    ] : []),
    ...items,
  ];
  if (lifecycle) {
    if (menu.length) menu.push({ type: "divider" });
    if (!lifecycle.disconnected) menu.push({
      label: lifecycle.labels?.disconnect ?? t("providers.common.disconnect"),
      variant: "destructive",
      isDisabled: lifecycle.busy,
      onClick: lifecycle.confirmDisconnect,
    });
    menu.push(...lifecycle.removal);
  }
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
      {/* Nothing runs while the connector is disconnected, so the page leads with what changes that. */}
      {lifecycle?.disconnected ? (
        <Button
          label={lifecycle.labels?.reconnect ?? t("providers.common.reconnect")}
          variant="primary"
          isLoading={lifecycle.busy}
          onClick={lifecycle.reconnect}
        />
      ) : primary && "href" in primary ? (
        <Button label={primary.label} variant="primary" href={primary.href} />
      ) : primary && (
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
