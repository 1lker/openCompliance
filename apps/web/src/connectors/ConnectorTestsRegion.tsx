import { useTranslation } from "react-i18next";
import type { ComponentProps } from "react";
import { Region } from "../ui/layout";
import { LifecycleText } from "../ui/status/LifecycleText";

type Props = Pick<ComponentProps<typeof Region>, "description" | "isDescriptionShown" | "actions" | "meta" | "children"> & {
  title?: string;
  running?: boolean;
};

/** The shared section also holds provider-specific setup, empty states and grouped targets. */
export function ConnectorTestsRegion({ title, running, meta, ...region }: Props) {
  const { t } = useTranslation("evidence-connectors");
  return (
    <Region
      {...region}
      title={title ?? t("providers.common.tests")}
      meta={running ? <LifecycleText kind="connector_run" state="running" /> : meta}
    />
  );
}
