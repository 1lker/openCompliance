import { QueryClientProvider } from "@tanstack/react-query";
import { createRootRoute, createRouter, Outlet, RouterProvider } from "@tanstack/react-router";
import { lazy, Suspense, useState } from "react";
import { createWorkspaceQueryClient } from "./data/queryClient";
import { PublicPageRoot } from "./routes/PublicPageRoot";
import { publicTrustCenterRoutes } from "./routes/publicTrustCenterRoutes";
import { PublicTrustCenterView } from "./routes/screens/PublicTrustCenterScreen";
import { trustCenterSiteSlug } from "./trust-center/public/embedded";
import { PublicTrustCenterSkeleton } from "./trust-center/public/PublicTrustCenterSkeleton";
import { PublicTrustCenterFrame } from "./ui/layout";

const PublicTrustCenterAccessView = lazy(() => import("./routes/screens/PublicTrustCenterAccessScreen")
  .then((module) => ({ default: module.PublicTrustCenterAccessView })));

/** The token of an access link on the Trust Center site (`/access/<token>`), if this page is one. */
function siteAccessToken(): string | null {
  if (typeof window === "undefined") return null;
  const match = /^\/access\/([^/]+)\/?$/.exec(window.location.pathname);
  if (!match?.[1]) return null;
  try {
    return decodeURIComponent(match[1]);
  } catch {
    return match[1];
  }
}

/**
 * The public Trust Center site (`OPEN_COMPLIANCE_TRUST_CENTER_ORIGIN`): one workspace's Trust Center
 * at `/`, with no router, workspace session or sign-in.
 */
function TrustCenterSiteRoot({ slug }: { slug: string }) {
  const [accessToken] = useState(siteAccessToken);
  return (
    <PublicPageRoot>
      <Suspense fallback={(
        <PublicTrustCenterFrame>
          <PublicTrustCenterSkeleton />
        </PublicTrustCenterFrame>
      )}
      >
        {accessToken === null
          ? <PublicTrustCenterView slug={slug} />
          : <PublicTrustCenterAccessView slug={slug} token={accessToken} trustCenterHref="/" />}
      </Suspense>
    </PublicPageRoot>
  );
}

/** The router of `/trust/<slug>` on the app's own address, which knows the public pages and nothing else. */
function createPublicRouter() {
  const root = createRootRoute({ component: () => <PublicPageRoot><Outlet /></PublicPageRoot> });
  return createRouter({
    routeTree: root.addChildren([...publicTrustCenterRoutes(root)]),
    // What no route catches reaches the failure page `main.tsx` draws, not the router's own.
    disableGlobalCatchBoundary: true,
  });
}

const queryClient = createWorkspaceQueryClient();
const siteSlug = trustCenterSiteSlug();
const router = siteSlug === null ? createPublicRouter() : null;

/**
 * What a visitor of a public Trust Center loads instead of `App.tsx`: the page and what it draws, with no workspace
 * code. Nothing here may import the workspace shell or `routes/router.tsx`.
 */
export default function PublicApp() {
  return (
    <QueryClientProvider client={queryClient}>
      {siteSlug !== null ? <TrustCenterSiteRoot slug={siteSlug} /> : router && <RouterProvider router={router} />}
    </QueryClientProvider>
  );
}
