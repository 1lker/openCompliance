import { useParams } from "@tanstack/react-router";
import { useEffect } from "react";
import { useTranslation } from "react-i18next";
import { PublicTrustCenterPage } from "../../trust-center/public/PublicTrustCenterPage";
import { SubscriptionLink } from "../../trust-center/public/SubscriptionLink";
import { usePublicTrustCenter } from "../../trust-center/public/queries";
import { usePublicAppearanceMenu } from "../publicAppearance";

/** The anonymous public Trust Center of `slug`, outside WorkspaceShell. */
export function PublicTrustCenterView({ slug }: { slug: string }) {
  const { t } = useTranslation("trust-visitor");
  const state = usePublicTrustCenter(slug);
  const appearanceMenu = usePublicAppearanceMenu();

  const pageTitle = state.kind === "ready"
    ? state.data.title
    : state.kind === "not_found"
      ? t("notFound")
      : t("trustCenter");

  useEffect(() => {
    document.title = pageTitle;
  }, [pageTitle]);

  return (
    <>
      <PublicTrustCenterPage key={slug} state={state} appearanceMenu={appearanceMenu} />
      <SubscriptionLink key={`subscription-${slug}`} slug={slug} />
    </>
  );
}

/** Anonymous public Trust Center route screen mounted at `/trust/$slug` outside WorkspaceShell. */
export default function PublicTrustCenterScreen() {
  const params = useParams({ strict: false });
  const slug = typeof params.slug === "string" ? params.slug : "";
  return <PublicTrustCenterView slug={slug} />;
}
