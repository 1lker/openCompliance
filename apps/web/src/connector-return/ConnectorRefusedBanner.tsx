import { useTranslation } from "react-i18next";
import { Banner } from "@astryxdesign/core/Banner";
import { Heading } from "@astryxdesign/core/Heading";
import { Text } from "@astryxdesign/core/Text";
import type { ReactNode } from "react";
import { roleNotAllowedDescription, type ConnectorReturn } from "./connectorReturn";

/**
 * What a member without workspace administration reads when a connector sent them back: the denied `Banner` of
 * DESIGN.md 4.5. It names the connector, says who can connect it, and holds `back`, the link to where the member
 * starts. The sentence is running text (an Astryx `Text` span), so on a phone its link keeps the line, as
 * DESIGN.md 4.4 allows.
 */
export function ConnectorRefusedBanner({ returned, back }: { returned: ConnectorReturn; back: ReactNode }) {
  const { t } = useTranslation("evidence-connectors");
  return (
    <Banner
      status="warning"
      role="alert"
      title={<Heading level={2}>{t("connectors.viewUnavailable")}</Heading>}
      description={<Text>{roleNotAllowedDescription(returned)}{back && <>{" "}{back}</>}</Text>}
    />
  );
}
