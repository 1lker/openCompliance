import { Divider } from "@astryxdesign/core/Divider";
import { Text } from "@astryxdesign/core/Text";
import { TopNav } from "@astryxdesign/core/TopNav";
import { VStack } from "@astryxdesign/core/VStack";
import type { ReactNode } from "react";

/**
 * Standalone frame for the anonymous public Trust Center page: a minimal top bar with the product
 * label and theme switcher, and one centered reading column with zero internal workspace chrome.
 */
export function PublicTrustCenterShell({
  appearanceMenu,
  children,
}: {
  appearanceMenu: ReactNode;
  children: ReactNode;
}) {
  return (
    <VStack gap={0}>
      <TopNav
        className="evidence-topbar"
        heading={<Text as="span" type="label" weight="semibold">Open Compliance</Text>}
        endContent={appearanceMenu}
      />
      <Divider />
      <VStack as="main" gap={5} className="evidence-page">
        {children}
      </VStack>
    </VStack>
  );
}
