import { HStack } from "@astryxdesign/core/HStack";
import { Layout, LayoutContent, LayoutHeader } from "@astryxdesign/core/Layout";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import type { ReactNode } from "react";

/**
 * Standalone frame for the anonymous public Trust Center page (`table-page` / `LayoutContentWidth`):
 * a minimal full-bleed top bar aligned to the centered 960 px mixed-content column, with zero
 * internal workspace chrome.
 */
export function PublicTrustCenterShell({
  appearanceMenu,
  children,
}: {
  appearanceMenu?: ReactNode;
  children: ReactNode;
}) {
  return (
    <Layout
      height="auto"
      contentWidth={960}
      header={(
        <LayoutHeader role="banner" hasDivider padding={4}>
          <HStack gap={2} vAlign="center" hAlign="between" wrap="wrap">
            <Text as="span" type="label" weight="semibold">Open Compliance</Text>
            {appearanceMenu}
          </HStack>
        </LayoutHeader>
      )}
      content={(
        <LayoutContent role="main" padding={4} isScrollable={false}>
          <VStack gap={6} paddingBlockStart={2} paddingBlockEnd={8}>
            {children}
          </VStack>
        </LayoutContent>
      )}
    />
  );
}
