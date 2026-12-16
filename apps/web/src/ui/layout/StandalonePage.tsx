import { HStack } from "@astryxdesign/core/HStack";
import { Layout, LayoutContent, LayoutHeader } from "@astryxdesign/core/Layout";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { useState, type ReactNode } from "react";
import { useTranslation } from "react-i18next";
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
 *
 * Preview: from 1024 px the frame is split, a quiet brand panel on the start side (the mark, one line on what Open
 * Compliance is, on a faint grid) and the unchanged form column beside it; the top bar then drops its product name,
 * which the panel carries. Narrower, the top bar carries that one line under the product name.
 */
export function SignInFrame({
  appearanceMenu,
  children,
}: {
  appearanceMenu?: ReactNode;
  children: ReactNode;
}) {
  const { t } = useTranslation();
  return (
    <InsidePageContext.Provider value={true}>
      <div className="oc-sign-in-split">
        <aside className="oc-sign-in-brand" aria-label={t("brand.about")}>
          <HStack gap={2} vAlign="center" className="oc-sign-in-brand-name">
            <WorkspaceBrandMark />
            <Text weight="semibold">Open Compliance</Text>
          </HStack>
          <VStack gap={2} className="oc-sign-in-brand-copy">
            <Text as="p" type="large">{t("brand.tagline")}</Text>
            <Text as="p" color="secondary" className="oc-sign-in-brand-detail">
              {t("brand.detail")}
            </Text>
          </VStack>
          <Text type="supporting" color="secondary" className="oc-sign-in-brand-foot">{t("brand.footer")}</Text>
        </aside>
        <div className="oc-sign-in-main">
          <Layout
            height="fill"
            contentWidth={640}
            header={(
              <LayoutHeader role="banner" hasDivider padding={6}>
                <VStack gap={1}>
                  <HStack gap={2} justify="between" vAlign="center" wrap="wrap">
                    <HStack gap={2} vAlign="center" className="oc-sign-in-header-brand">
                      <WorkspaceBrandMark />
                      <Text weight="semibold">Open Compliance</Text>
                    </HStack>
                    {appearanceMenu}
                  </HStack>
                  <Text as="p" color="secondary" className="oc-sign-in-header-line">{t("brand.tagline")}</Text>
                </VStack>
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
        </div>
      </div>
    </InsidePageContext.Provider>
  );
}

/**
 * Standalone frame for the anonymous public Trust Center page (LAYOUT-SPEC §2 mixed-content column at 960 px):
 * minimal full-bleed header aligned to the centered 960 px column, with zero internal workspace chrome.
 */
/** The top bar's start: the organisation's logo, or the product name without one and when the image cannot be read. */
function PublicBrand({ logo }: { logo?: { src: string; name: string } }) {
  const [failed, setFailed] = useState<string>();
  if (!logo || failed === logo.src) return <Text weight="semibold">Open Compliance</Text>;
  return <img className="oc-public-logo" src={logo.src} alt={logo.name} onError={() => setFailed(logo.src)} />;
}

export function PublicTrustCenterFrame({
  logo,
  appearanceMenu,
  pageHeader,
  notice,
  children,
}: {
  /** The organisation's logo and its name; it takes the product name's place in the top bar. */
  logo?: { src: string; name: string };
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
              <PublicBrand logo={logo} />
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
