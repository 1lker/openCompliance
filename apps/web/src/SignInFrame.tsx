import { useTranslation } from "react-i18next";
import { HStack } from "@astryxdesign/core/HStack";
import { Layout, LayoutContent, LayoutHeader } from "@astryxdesign/core/Layout";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import type { ReactNode } from "react";
import { WorkspaceBrandMark } from "./ui/layout/BrandMark";
import { InsidePageContext } from "./ui/layout/PageContext";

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
            <Text as="p" type="large">{t("brand.tag")}</Text>
            <Text as="p" color="secondary" className="oc-sign-in-brand-detail">
              {t("brand.detail")}
            </Text>
          </VStack>
          <Text type="supporting" color="secondary" className="oc-sign-in-brand-foot">{t("brand.foot")}</Text>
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
                  <Text as="p" color="secondary" className="oc-sign-in-header-line">{t("brand.tag")}</Text>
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
