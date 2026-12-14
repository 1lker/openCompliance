import { HStack } from "@astryxdesign/core/HStack";
import { Layout, LayoutContent, LayoutHeader } from "@astryxdesign/core/Layout";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import type { ReactNode } from "react";
import { WorkspaceBrandMark } from "./BrandMark";
import { InsidePageContext } from "./PageContext";
import "../ui.css";

/**
 * Minimal full-height canvas frame used while the initial `/api/session` check is in flight
 * so signed-in full loads do not flash the public sign-in banner or Appearance menu.
 */
export function EntryPendingFrame({ children }: { children: ReactNode }) {
  return (
    <InsidePageContext.Provider value={true}>
      <Layout
        height="fill"
        contentWidth={640}
        content={(
          <LayoutContent role="main" padding={6}>
            <VStack gap={6} className="oc-sign-in-content">
              {children}
            </VStack>
          </LayoutContent>
        )}
      />
    </InsidePageContext.Provider>
  );
}

/**
 * Standalone sign-in and session-check frame (LAYOUT-SPEC §2 form column capped at 640 px,
 * with a minimal top bar holding the product name and appearance menu).
 */
export function SignInFrame({
  appearanceMenu,
  children,
}: {
  appearanceMenu?: ReactNode;
  children: ReactNode;
}) {
  return (
    <InsidePageContext.Provider value={true}>
      <Layout
        height="fill"
        contentWidth={640}
        header={(
          <LayoutHeader role="banner" hasDivider padding={6}>
            <HStack gap={2} justify="between" vAlign="center" wrap="wrap">
              <HStack gap={2} vAlign="center">
                <WorkspaceBrandMark />
                <Text weight="semibold">Open Compliance</Text>
              </HStack>
              {appearanceMenu}
            </HStack>
          </LayoutHeader>
        )}
        content={(
          <LayoutContent role="main" padding={6}>
            <VStack gap={6} className="oc-sign-in-content">
              {children}
            </VStack>
          </LayoutContent>
        )}
      />
    </InsidePageContext.Provider>
  );
}

/**
 * Standalone frame for the anonymous public Trust Center page (LAYOUT-SPEC §2 mixed-content column at 960 px):
 * minimal full-bleed header aligned to the centered 960 px column, with zero internal workspace chrome.
 */
export function PublicTrustCenterFrame({
  appearanceMenu,
  pageHeader,
  notice,
  children,
}: {
  appearanceMenu?: ReactNode;
  /** Optional un-divided page title / intro header rendered above the divided regions stack. */
  pageHeader?: ReactNode;
  /** Optional status or error banner rendered above the divided regions stack without drawing a divider beneath it. */
  notice?: ReactNode;
  children: ReactNode;
}) {
  return (
    <InsidePageContext.Provider value={true}>
      <Layout
        height="auto"
        contentWidth={960}
        header={(
          <LayoutHeader role="banner" hasDivider padding={6}>
            <HStack gap={2} justify="between" vAlign="center" wrap="wrap">
              <Text weight="semibold">Open Compliance</Text>
              {appearanceMenu}
            </HStack>
          </LayoutHeader>
        )}
        content={(
          <LayoutContent role="main" padding={6} isScrollable={false}>
            {pageHeader || notice ? (
              <VStack gap={6}>
                {pageHeader}
                {notice}
                <VStack gap={6} className="oc-page-regions">
                  {children}
                </VStack>
              </VStack>
            ) : (
              <VStack gap={6} className="oc-page-regions">
                {children}
              </VStack>
            )}
          </LayoutContent>
        )}
      />
    </InsidePageContext.Provider>
  );
}
