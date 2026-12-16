import { useTranslation } from "react-i18next";
import { useParams } from "@tanstack/react-router";
import { useEffect } from "react";
import { AccessGrantPage } from "../../trust-center/public/AccessGrantPage";
import { useAccessGrant } from "../../trust-center/public/useAccessGrant";
import { publicTrustCenterHref } from "../paths";
import { usePublicAppearanceMenu } from "../publicAppearance";

/**
 * Page an approved Trust Center access link opens: `/trust/$slug/access/$token` on the app, or
 * `/access/$token` on the Trust Center site, whose Trust Center page is `/`.
 */
export function PublicTrustCenterAccessView({ slug, token, trustCenterHref }: {
  slug: string;
  token: string;
  trustCenterHref: string;
}) {
  const { t } = useTranslation("trust-center");
  const state = useAccessGrant(slug, token);
  const appearanceMenu = usePublicAppearanceMenu();

  const pageTitle = state.kind === "ready" ? t("grant.pageTitle", { title: state.grant.title }) : t("grant.title");
  useEffect(() => {
    document.title = pageTitle;
  }, [pageTitle]);

  return <AccessGrantPage state={state} appearanceMenu={appearanceMenu} trustCenterHref={trustCenterHref} />;
}

export default function PublicTrustCenterAccessScreen() {
  const params = useParams({ strict: false });
  const slug = typeof params.slug === "string" ? params.slug : "";
  const token = typeof params.token === "string" ? params.token : "";
  return <PublicTrustCenterAccessView slug={slug} token={token} trustCenterHref={publicTrustCenterHref(slug)} />;
}
