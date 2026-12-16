import { Trans, useTranslation } from "react-i18next";
import { Text } from "@astryxdesign/core/Text";
import type { FollowUpTargetDisplay } from "./types";
import { MachineText } from "../ui/layout";

/**
 * What a follow-up points at: a label, not a status, so it is plain text. Quiet beside other text; `isTitle` when it
 * names the follow-up's own entry.
 */
export function FollowUpTargetText({ target, isTitle = false }: { target: FollowUpTargetDisplay; isTitle?: boolean }) {
  const { t } = useTranslation("audit-review");
  const color = isTitle ? undefined : "secondary";
  const weight = isTitle ? "semibold" : undefined;
  if (target.kind === "check_wide") return <Text color={color} weight={weight}>{t("checkWide")}</Text>;
  return (
    <Text color={color} weight={weight}>
      {target.kind === "observation_labeled"
        ? <><Trans ns="audit-review" i18nKey="observationLabel" values={{ label: target.label }} components={{ identifier: <MachineText as="span" color={color}>{target.observationId}</MachineText> }} /></>
        : <><Trans ns="audit-review" i18nKey="observationId" components={{ identifier: <MachineText as="span" color={color}>{target.observationId}</MachineText> }} /></>}
    </Text>
  );
}
