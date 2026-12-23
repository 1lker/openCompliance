import { createRoute, lazyRouteComponent, type AnyRootRoute } from "@tanstack/react-router";
import { useTranslation } from "react-i18next";
import { PublicTrustCenterShell } from "../trust-center/public/PublicTrustCenterShell";
import { PageFailure } from "../ui/layout";
import { PageSkeleton } from "../ui/states/PageSkeleton";
import { GuardedReloadButton } from "./GuardedReloadButton";
import { LazyRoutePending } from "./loadedRoutes";
import { publicTrustCenterAccessPath, publicTrustCenterPath } from "./paths";
import { usePublicAppearanceMenu } from "./publicAppearance";

/** What a public page shows while its code loads. */
export function PublicTrustCenterPending() {
  const { t } = useTranslation("trust-center");
  const appearanceMenu = usePublicAppearanceMenu();
  return (
    <PublicTrustCenterShell appearanceMenu={appearanceMenu}>
      <PageSkeleton kind="record" label={t("loading")} />
    </PublicTrustCenterShell>
  );
}

function PublicTrustCenterRouteError() {
  const { t } = useTranslation("trust-visitor");
  const appearanceMenu = usePublicAppearanceMenu();
  return (
    <PublicTrustCenterShell appearanceMenu={appearanceMenu}>
      <PageFailure
        kind="load"
        headingLevel={2}
        title={t("loadError")}
        description={t("loadHint")}
        action={<GuardedReloadButton />}
      />
    </PublicTrustCenterShell>
  );
}

/**
 * The anonymous Trust Center page and its access links. The workspace router has them for a link followed inside the
 * app, the public router (`PublicApp.tsx`) for a visitor, who loads no workspace code.
 */
export function publicTrustCenterRoutes<Parent extends AnyRootRoute>(parent: Parent) {
  const page = createRoute({
    getParentRoute: () => parent,
    path: publicTrustCenterPath,
    component: lazyRouteComponent(() => import("./screens/PublicTrustCenterScreen").catch((cause: unknown) => {
      throw new Error("The public Trust Center could not be loaded", { cause });
    })),
    pendingMs: 0,
    pendingMinMs: 0,
    pendingComponent: () => (
      <LazyRoutePending>
        <PublicTrustCenterPending />
      </LazyRoutePending>
    ),
    errorComponent: PublicTrustCenterRouteError,
  });
  const access = createRoute({
    getParentRoute: () => parent,
    path: publicTrustCenterAccessPath,
    component: lazyRouteComponent(() => import("./screens/PublicTrustCenterAccessScreen").catch((cause: unknown) => {
      throw new Error("The shared Trust Center documents could not be loaded", { cause });
    })),
    pendingMs: 0,
    pendingMinMs: 0,
    pendingComponent: () => (
      <LazyRoutePending>
        <PublicTrustCenterPending />
      </LazyRoutePending>
    ),
    errorComponent: PublicTrustCenterRouteError,
  });
  return [page, access] as const;
}
