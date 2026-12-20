import { useTranslation } from "react-i18next";
import type { ComponentProps } from "react";
import { isTipDescription } from "../ui/DescriptionTip";
import { Region } from "../ui/layout";
import { LifecycleText } from "../ui/status/LifecycleText";
import { WrittenText } from "../ui/WrittenText";

type Props = Pick<ComponentProps<typeof Region>, "description" | "isDescriptionShown" | "actions" | "meta" | "children"> & {
  title?: string;
  running?: boolean;
};

/** Keep the band for the heading and controls. Visible explanations lead the section body. */
export function ConnectorTestsRegion({ title, running, meta, description, isDescriptionShown, actions, children }: Props) {
  const { t } = useTranslation("evidence-connectors");
  const tip = !isDescriptionShown && isTipDescription(description);
  return (
    <Region
      title={title ?? t("providers.common.tests")}
      meta={running ? <LifecycleText kind="connector_run" state="running" /> : meta}
      actions={actions}
      description={tip ? description : undefined}
    >
      {!tip && description && <WrittenText color="secondary">{description}</WrittenText>}
      {children}
    </Region>
  );
}
