import { Banner } from "@astryxdesign/core/Banner";
import { Heading } from "@astryxdesign/core/Heading";
import { Text } from "@astryxdesign/core/Text";
import type { ReactNode } from "react";
import { roleNotAllowedDescription, type ConnectorReturn } from "./connectorReturn";

/**
 * What a member whose role may not connect reads when a connector sent them back: the denied `Banner` of
 * DESIGN.md 4.5. It names the connector, says who to ask, and holds `back`, the link to where the role goes. The
 * sentence is running text (an Astryx `Text` span), so on a phone its link keeps the line, as DESIGN.md 4.4 allows.
 */
export function ConnectorRefusedBanner({ returned, back }: { returned: ConnectorReturn; back: ReactNode }) {
  return (
    <Banner
      status="warning"
      role="alert"
      title={<Heading level={2}>View unavailable</Heading>}
      description={<Text>{roleNotAllowedDescription(returned)} {back}</Text>}
    />
  );
}
