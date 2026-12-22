import { expect, test, type Page } from "@playwright/test";
import { followRailLink, navigationToggle } from "./support/workspaceNavigation";
import { isRedirect } from "@tanstack/react-router";
import { existsSync } from "node:fs";
import { basename, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { createServer, type Plugin, type ViteDevServer } from "vite";
import type { WorkspaceAccess } from "../src/api";
import type { components } from "../src/generated/schema";
import {
  canonicalOrLegacyViewForPath,
  homePath,
  publicTrustCenterAccessPath,
  unsubscribePath,
  publicTrustCenterPath,
  signupPath,
  viewForPath,
  viewPaths,
} from "../src/routes/paths";
import { isRoleRestricted } from "../src/workspace-session/selectors";
import type { WorkspaceView } from "../src/workspace-session/types";
import { routeChecks } from "./support/checkRoutes";
import { person } from "./support/people";

type Risk = components["schemas"]["ProgramRisk"];

const operator = { workspaceId: "northwind", memberId: "priya-shah", role: "operator" } satisfies WorkspaceAccess;
const reviewer = { workspaceId: "northwind", memberId: "marcus-lee", role: "reviewer" } satisfies WorkspaceAccess;
const riskPath = /\/api\/program\/risks(?:\?|$)/;
const priya = person("priya-shah", "Priya Shah");
const restoreRisk: Risk = {
  scenarios: [],
  id: "29", title: "Restore job can miss its window", riskStatement: "A stalled job can delay data recovery.",
  ownerMemberId: "priya-shah", ownerActive: true, owner: priya, scopeEntries: [], likelihood: "medium", impact: "high",
  treatment: null, exceptions: [], createdAt: "2026-12-01T10:11:12Z", createdByMemberId: "priya-shah", createdBy: priya,
  revision: 1, revisedAt: "2026-12-01T10:11:12Z", revisedByMemberId: "priya-shah", revisedBy: priya, acceptance: null,
  ownerAcceptance: null,
};

async function mockSession(page: Page, getAccess: () => WorkspaceAccess | undefined) {
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/session", (route) => {
    const access = getAccess();
    return access ? route.fulfill({ json: access }) : route.fulfill({ status: 401, json: { error: "sign_in_required" } });
  });
}

async function mockChecks(page: Page, access: WorkspaceAccess) {
  await page.route(/\/api\/overview(?:\?|$)/, (route) => route.fulfill({ json: {
    access, total: 0, passed: 0, failed: 0, insufficientEvidence: 0, repositoryCount: 0, latestCheckedAt: null, recentChecks: [],
  } }));
  await routeChecks(page, (route) => route.fulfill({ json: { access, checks: [] } }));
}

function pageHeading(page: Page, name: string) {
  return page.getByRole("heading", { name, exact: true, level: 1 });
}

async function openNavigation(page: Page) {
  if ((page.viewportSize()?.width ?? 1440) >= 1024) {
    return page.getByRole("navigation", { name: "Workspace navigation", exact: true });
  }
  await navigationToggle(page).click();
  return page.getByRole("dialog", { name: "Navigation", exact: true });
}

const tester = { workspaceId: "northwind", memberId: "tara-kim", role: "tester" } satisfies WorkspaceAccess;
const participant = { workspaceId: "northwind", memberId: "sam-patel", role: "participant" } satisfies WorkspaceAccess;
const demoParticipant = { workspaceId: "demo", memberId: "demo-member", role: "participant" } satisfies WorkspaceAccess;
const candidateAccesses: readonly WorkspaceAccess[] = [operator, reviewer, tester, participant, demoParticipant];

type RouterModule = typeof import("../src/routes/router");
type OutletModule = typeof import("../src/routes/WorkspaceRouteOutlet");
type FeedbackModule = typeof import("../src/WorkspaceFeedback");
type SettingsSectionsModule = typeof import("../src/settings/sections");
type PrivacyShellModule = typeof import("../src/privacy/PrivacyShell");
type AuditsShellModule = typeof import("../src/audits/AuditsShell");

type WorkspaceChildRoute = {
  options: {
    path?: string;
    getParentRoute?: () => unknown;
    beforeLoad?: (options: {
      context: { session: { access?: WorkspaceAccess } };
      location: { pathname: string; searchStr: string; hash: string };
      params: Record<string, string>;
    }) => unknown;
    component?: { preload?: () => Promise<unknown> };
    pendingComponent?: () => unknown;
    errorComponent?: unknown;
  };
};

const nonStandardCanonicalScreens: Partial<Record<WorkspaceView, string>> = {
  settings: "SettingsIndexScreen",
  privacy: "PrivacyIndexScreen",
  audits: "AuditsIndexScreen",
  changes: "ChangeRecordsScreen",
};

function matchesCanonicalScreen(view: WorkspaceView, screenName: string): boolean {
  const override = nonStandardCanonicalScreens[view];
  if (override !== undefined) return screenName === override;
  return screenName.endsWith("Screen")
    && screenName.slice(0, -"Screen".length).toLowerCase() === view.replaceAll("-", "");
}

function samplePathAndParams(routePath: string): { pathname: string; params: Record<string, string> } {
  const params: Record<string, string> = {};
  const pathname = routePath.replace(/\$([A-Za-z0-9_]+)/g, (_match, name: string) => {
    params[name] = "sample-id";
    return "sample-id";
  });
  return { pathname, params };
}

function pendingViewProp(element: unknown, expectedComponent: unknown): string | undefined {
  if (typeof element !== "object" || element === null) return undefined;
  const record = element as { type?: unknown; props?: { view?: unknown; children?: unknown } };
  if (record.type === expectedComponent) {
    return typeof record.props?.view === "string" ? record.props.view : undefined;
  }
  if (typeof record.type === "function" && record.props?.children !== undefined) {
    return pendingViewProp(record.props.children, expectedComponent);
  }
  // A wrapper that picks the pending shape at render time (ScreenPending) passes its view on.
  if (typeof record.type === "function" && typeof record.props?.view === "string") return record.props.view;
  return undefined;
}

async function runBeforeLoad(
  route: WorkspaceChildRoute,
  {
    access,
    pathname,
    searchStr = "",
    hash = "",
    params = {},
  }: {
    access?: WorkspaceAccess;
    pathname: string;
    searchStr?: string;
    hash?: string;
    params?: Record<string, string>;
  },
): Promise<{ ok: true } | { ok: false; thrown: unknown }> {
  const beforeLoad = route.options.beforeLoad;
  if (!beforeLoad) return { ok: true };
  try {
    await beforeLoad({
      context: { session: access ? { access } : {} },
      location: { pathname, searchStr, hash },
      params,
    });
    return { ok: true };
  } catch (thrown) {
    return { ok: false, thrown };
  }
}

function expectRedirect(
  outcome: { ok: true } | { ok: false; thrown: unknown },
  contextLabel: string,
): { href: string; replace: boolean | undefined } {
  expect(outcome.ok, `${contextLabel} must throw a redirect`).toBe(false);
  const thrown = outcome.ok ? undefined : outcome.thrown;
  expect(isRedirect(thrown), `${contextLabel} must throw a TanStack Router redirect`).toBe(true);
  if (!isRedirect(thrown)) throw new Error(`${contextLabel} did not throw a redirect`);
  expect(typeof thrown.options.href, `${contextLabel} redirect href`).toBe("string");
  return { href: thrown.options.href ?? "", replace: thrown.options.replace };
}

test("opens every workspace view at its own path", async () => {
  const webRoot = fileURLToPath(new URL("..", import.meta.url));
  const screensDir = resolve(webRoot, "src/routes/screens");
  let loadedScreens: string[] = [];

  const recordScreenLoads: Plugin = {
    name: "record-route-screen-loads",
    enforce: "pre",
    load(id) {
      const cleanId = id.split("?", 1)[0] ?? id;
      if (!cleanId.startsWith(`${screensDir}/`) || !cleanId.endsWith(".tsx")) return null;
      if (!existsSync(cleanId)) return null;
      const screenName = basename(cleanId, ".tsx");
      loadedScreens.push(screenName);
      return `export default function ${screenName}() { return null; }`;
    },
  };

  const server: ViteDevServer = await createServer({
    root: webRoot,
    configFile: false,
    logLevel: "silent",
    esbuild: { jsx: "automatic" },
    plugins: [recordScreenLoads],
    server: { middlewareMode: true, hmr: false, watch: null },
    appType: "custom",
    optimizeDeps: { noDiscovery: true },
    ssr: { noExternal: ["@astryxdesign/core"] },
  });

  async function loadRouteScreenName(route: WorkspaceChildRoute, label: string): Promise<string> {
    const component = route.options.component;
    expect(typeof component?.preload, `${label} must use lazyRouteComponent`).toBe("function");
    for (const mod of server.moduleGraph.idToModuleMap.values()) {
      if (mod.id?.startsWith(`${screensDir}/`)) {
        server.moduleGraph.invalidateModule(mod);
      }
    }
    loadedScreens = [];
    await component?.preload?.();
    expect(loadedScreens.length, `${label} must load exactly one screen module`).toBe(1);
    return loadedScreens[0]!;
  }

  try {
    const [routerMod, outletMod, feedbackMod, settingsMod, privacyMod, auditsMod] = await Promise.all([
      server.ssrLoadModule("/src/routes/router.tsx") as Promise<RouterModule>,
      server.ssrLoadModule("/src/routes/WorkspaceRouteOutlet.tsx") as Promise<OutletModule>,
      server.ssrLoadModule("/src/WorkspaceFeedback.tsx") as Promise<FeedbackModule>,
      server.ssrLoadModule("/src/settings/sections.ts") as Promise<SettingsSectionsModule>,
      server.ssrLoadModule("/src/privacy/PrivacyShell.tsx") as Promise<PrivacyShellModule>,
      server.ssrLoadModule("/src/audits/AuditsShell.tsx") as Promise<AuditsShellModule>,
    ]);

    const { createWorkspaceRouter } = routerMod;
    const { ViewRestrictedError, WorkspaceRouteError } = outletMod;
    const { WorkspacePending } = feedbackMod;
    const { firstAllowedSettingsHref } = settingsMod;
    const { firstAllowedPrivacyHref } = privacyMod;
    const { firstAllowedAuditsHref } = auditsMod;

    const router = createWorkspaceRouter(() => null);
    const rootRoute = router.routeTree;
    const children = (rootRoute.children ?? []) as readonly WorkspaceChildRoute[];
    expect(children.length, "router must register child routes").toBeGreaterThan(0);

    // 1. Every registered child route must attach to rootRoute and have a unique path.
    const routesByPath = new Map<string, WorkspaceChildRoute>();
    for (const child of children) {
      const routePath = child.options.path;
      expect(typeof routePath === "string" && routePath.length > 0, "every child route needs a path").toBe(true);
      if (typeof routePath !== "string") continue;
      expect(child.options.getParentRoute?.(), `route ${routePath} must mount under rootRoute`).toBe(rootRoute);
      expect(routesByPath.has(routePath), `duplicate route path registered: ${routePath}`).toBe(false);
      routesByPath.set(routePath, child);
    }

    const viewEntries = Object.entries(viewPaths) as [WorkspaceView, string][];
    const viewByCanonicalPath = new Map<string, WorkspaceView>(viewEntries.map(([view, path]) => [path, view]));
    const registeredCanonicalSamplePaths = new Set<string>([homePath]);
    for (const [view, path] of viewEntries) {
      expect(routesByPath.has(path), `the ${view} view has no route at ${path}`).toBe(true);
      if (view !== "overview" && view !== "iso27001-isms" && view !== "hipaa-risk-assessment") registeredCanonicalSamplePaths.add(path);
    }
    expect(routesByPath.has(homePath), `missing home route at ${homePath}`).toBe(true);
    expect(routesByPath.has(publicTrustCenterPath), `missing public Trust Center route at ${publicTrustCenterPath}`).toBe(true);
    expect(routesByPath.has(publicTrustCenterAccessPath), `missing Trust Center access link route at ${publicTrustCenterAccessPath}`).toBe(true);
    expect(routesByPath.has(unsubscribePath), `missing email unsubscribe route at ${unsubscribePath}`).toBe(true);
    expect(routesByPath.has(signupPath), `missing company sign-up route at ${signupPath}`).toBe(true);
    expect(routesByPath.has("$"), "missing unknown-path catch-all route").toBe(true);

    const detailRoutes: [string, WorkspaceView, WorkspaceChildRoute][] = [];
    const legacyRedirectRoutes: [string, WorkspaceView, WorkspaceChildRoute][] = [];
    for (const [routePath, route] of routesByPath) {
      if (
        routePath === homePath
        || viewByCanonicalPath.has(routePath)
        || routePath === publicTrustCenterPath
        || routePath === publicTrustCenterAccessPath
        || routePath === unsubscribePath
        || routePath === signupPath
        || routePath === "$"
      ) {
        continue;
      }
      const { pathname } = samplePathAndParams(routePath);
      const canonicalDetailView = viewForPath(pathname);
      if (canonicalDetailView !== undefined) {
        detailRoutes.push([routePath, canonicalDetailView, route]);
        registeredCanonicalSamplePaths.add(pathname);
        continue;
      }
      const legacyView = canonicalOrLegacyViewForPath(pathname);
      expect(legacyView, `unclassified route registered at ${routePath}`).toBeDefined();
      if (legacyView !== undefined) legacyRedirectRoutes.push([routePath, legacyView, route]);
    }

    async function assertGuardedScreenRoute(
      route: WorkspaceChildRoute,
      view: WorkspaceView,
      routePath: string,
      samplePathname: string,
      params: Record<string, string>,
    ): Promise<string> {
      const label = `${view} (${routePath})`;
      expect(typeof route.options.beforeLoad, `${label} must define beforeLoad`).toBe("function");
      expect(
        pendingViewProp(route.options.pendingComponent?.(), WorkspacePending),
        `${label} pendingComponent must render WorkspacePending for ${view}`,
      ).toBe(view);
      expect(route.options.errorComponent, `${label} errorComponent`).toBe(WorkspaceRouteError);

      const signedOut = await runBeforeLoad(route, { pathname: samplePathname, params });
      expect(signedOut.ok, `${label} must stay on its own path when signed out`).toBe(true);

      const restrictedAccess = candidateAccesses.find((access) => isRoleRestricted(access, view));
      expect(restrictedAccess, `candidate restricted access for ${view}`).toBeDefined();
      if (restrictedAccess) {
        const denied = await runBeforeLoad(route, { access: restrictedAccess, pathname: samplePathname, params });
        expect(denied.ok, `${label} must throw ViewRestrictedError for restricted role ${restrictedAccess.role}`).toBe(false);
        const thrown = denied.ok ? undefined : denied.thrown;
        expect(thrown, `${label} must throw ViewRestrictedError`).toBeInstanceOf(ViewRestrictedError);
        if (thrown instanceof ViewRestrictedError) {
          expect(thrown.view, `${label} ViewRestrictedError view`).toBe(view);
        }
      }

      const allowedAccess = candidateAccesses.find((access) => !isRoleRestricted(access, view));
      expect(allowedAccess, `candidate allowed access for ${view}`).toBeDefined();
      if (allowedAccess) {
        const permitted = await runBeforeLoad(route, { access: allowedAccess, pathname: samplePathname, params });
        expect(permitted.ok, `${label} must allow permitted role ${allowedAccess.role}`).toBe(true);
      }

      return loadRouteScreenName(route, label);
    }

    // 2. Home route (overview): screenOptions("overview"), legacy ?view= redirect, unknown ?view= passthrough, and guardView("overview").
    const seenCanonicalScreens = new Map<string, WorkspaceView>();
    const homeRoute = routesByPath.get(homePath)!;
    const homeScreen = await assertGuardedScreenRoute(homeRoute, "overview", homePath, homePath, {});
    expect(matchesCanonicalScreen("overview", homeScreen), `home route loaded unexpected screen ${homeScreen}`).toBe(true);
    seenCanonicalScreens.set(homeScreen, "overview");
    const legacyHomeRedirect = expectRedirect(
      await runBeforeLoad(homeRoute, { pathname: homePath, searchStr: "?view=controls&control=7", hash: "sec" }),
      "home legacy ?view= redirect",
    );
    expect(legacyHomeRedirect).toEqual({ href: "/controls?control=7#sec", replace: true });
    expect(
      (await runBeforeLoad(homeRoute, { pathname: homePath, searchStr: "?view=unknown-view" })).ok,
      "home unknown ?view= stays on /",
    ).toBe(true);

    // 3. /overview redirects to / preserving query and hash.
    const overviewRoute = routesByPath.get(viewPaths.overview)!;
    expect(overviewRoute.options.component, "overview redirect route must not render a screen").toBeUndefined();
    expect(overviewRoute.options.pendingComponent, "overview redirect route must not set pendingComponent").toBeUndefined();
    const overviewRedirect = expectRedirect(
      await runBeforeLoad(overviewRoute, { pathname: viewPaths.overview, searchStr: "?tab=1", hash: "sec" }),
      "overviewRoute",
    );
    expect(overviewRedirect).toEqual({ href: `${homePath}?tab=1#sec`, replace: true });

    // 4. /iso-27001 redirects to /frameworks with the ISO 27001 pack parameter.
    const isoRoute = routesByPath.get(viewPaths["iso27001-isms"])!;
    expect(isoRoute.options.component, "iso27001-isms redirect route must not render a screen").toBeUndefined();
    const isoRedirect = expectRedirect(
      await runBeforeLoad(isoRoute, { pathname: viewPaths["iso27001-isms"], searchStr: "?tab=controls", hash: "sec" }),
      "iso27001IsmsRoute",
    );
    expect(isoRedirect.replace, "iso27001IsmsRoute replace").toBe(true);
    const isoDest = new URL(isoRedirect.href, "http://localhost");
    expect(isoDest.pathname).toBe(viewPaths.frameworks);
    expect(isoDest.searchParams.get("pack")).toBe("shipped/iso-iec-27001/2022");
    expect(isoDest.searchParams.get("tab")).toBe("controls");
    expect(isoDest.hash).toBe("#sec");

    // 4b. The HIPAA risk assessments path redirects to the Risk assessment tab of the HIPAA Security Rule page.
    const hipaaRoute = routesByPath.get(viewPaths["hipaa-risk-assessment"])!;
    expect(hipaaRoute.options.component, "hipaa-risk-assessment redirect route must not render a screen").toBeUndefined();
    const hipaaRedirect = expectRedirect(
      await runBeforeLoad(hipaaRoute, { pathname: viewPaths["hipaa-risk-assessment"], hash: "sec" }),
      "hipaaRiskAssessmentRoute",
    );
    expect(hipaaRedirect.replace, "hipaaRiskAssessmentRoute replace").toBe(true);
    const hipaaDest = new URL(hipaaRedirect.href, "http://localhost");
    expect(hipaaDest.pathname).toBe(viewPaths.frameworks);
    expect(hipaaDest.searchParams.get("pack")).toBe("shipped/hipaa-security-rule/45cfr164c-2020");
    expect(hipaaDest.searchParams.get("tab")).toBe("risk-assessment");
    expect(hipaaDest.hash).toBe("#sec");

    // 5. All other 69 canonical views in viewPaths: screenOptions(view, ...) + guardView / index redirect.
    const indexRedirectResolvers: Partial<Record<WorkspaceView, (access: WorkspaceAccess) => string | undefined>> = {
      settings: firstAllowedSettingsHref,
      privacy: firstAllowedPrivacyHref,
      audits: firstAllowedAuditsHref,
    };

    for (const [view, path] of viewEntries) {
      if (view === "overview" || view === "iso27001-isms" || view === "hipaa-risk-assessment") continue;
      const route = routesByPath.get(path)!;
      const indexResolver = indexRedirectResolvers[view];
      let screenName: string;

      if (indexResolver) {
        const label = `${view} (${path})`;
        expect(typeof route.options.beforeLoad, `${label} must define beforeLoad`).toBe("function");
        expect(
          pendingViewProp(route.options.pendingComponent?.(), WorkspacePending),
          `${label} pendingComponent must render WorkspacePending for ${view}`,
        ).toBe(view);
        expect(route.options.errorComponent, `${label} errorComponent`).toBe(WorkspaceRouteError);
        expect((await runBeforeLoad(route, { pathname: path })).ok, `${label} stays on path when signed out`).toBe(true);

        // Every member outside the demo workspace reaches Settings (its AI assistants section).
        const deniedAccess = view === "settings" ? demoParticipant : participant;
        const denied = await runBeforeLoad(route, { access: deniedAccess, pathname: path });
        expect(denied.ok, `${label} must deny ${deniedAccess.workspaceId} ${deniedAccess.role}`).toBe(false);
        const thrown = denied.ok ? undefined : denied.thrown;
        expect(thrown, `${label} must throw ViewRestrictedError`).toBeInstanceOf(ViewRestrictedError);
        if (thrown instanceof ViewRestrictedError) expect(thrown.view, `${label} ViewRestrictedError view`).toBe(view);

        const expectedHref = indexResolver(operator);
        expect(expectedHref, `${label} expected operator redirect target`).toBeDefined();
        const indexRedirect = expectRedirect(
          await runBeforeLoad(route, { access: operator, pathname: path }),
          `${label} operator index redirect`,
        );
        expect(indexRedirect).toEqual({ href: expectedHref, replace: true });
        expect(
          registeredCanonicalSamplePaths.has(expectedHref ?? ""),
          `${label} index redirect target ${expectedHref} must be registered`,
        ).toBe(true);
        screenName = await loadRouteScreenName(route, label);
      } else {
        screenName = await assertGuardedScreenRoute(route, view, path, path, {});
      }

      expect(
        matchesCanonicalScreen(view, screenName),
        `route ${path} (${view}) loaded unexpected screen ${screenName}`,
      ).toBe(true);
      expect(
        seenCanonicalScreens.has(screenName),
        `screen ${screenName} is wired to both ${seenCanonicalScreens.get(screenName)} and ${view}`,
      ).toBe(false);
      seenCanonicalScreens.set(screenName, view);
    }

    // Evidence session sub-route guard check (reviewer allowed on /evidence, denied on ?section=requests).
    const evidenceSessionDenied = await runBeforeLoad(routesByPath.get(viewPaths.evidence)!, {
      access: reviewer,
      pathname: viewPaths.evidence,
      searchStr: "?section=requests",
    });
    expect(evidenceSessionDenied.ok, "evidence ?section=requests must deny reviewer").toBe(false);
    expect(evidenceSessionDenied.ok ? undefined : evidenceSessionDenied.thrown).toBeInstanceOf(ViewRestrictedError);

    // 6. Parameterized canonical detail routes enforce screenOptions and guardView for their view.
    for (const [routePath, detailView, route] of detailRoutes) {
      const { pathname, params } = samplePathAndParams(routePath);
      const screenName = await assertGuardedScreenRoute(route, detailView, routePath, pathname, params);
      expect(screenName.endsWith("Screen"), `detail route ${routePath} loaded unexpected screen ${screenName}`).toBe(true);
    }

    // 7. Every legacy redirect route redirects with replace: true to a registered canonical path for the same view.
    for (const [routePath, expectedView, route] of legacyRedirectRoutes) {
      const { pathname, params } = samplePathAndParams(routePath);
      const redirected = expectRedirect(
        await runBeforeLoad(route, { pathname, searchStr: "?probe=1", hash: "sec", params }),
        `legacy redirect ${routePath}`,
      );
      expect(redirected.replace, `legacy redirect ${routePath} must use replace: true`).toBe(true);
      const dest = new URL(redirected.href, "http://localhost");
      // The old setup-check address opens Server health, where its probes now live.
      // The address people guess for the account section opens that section of Settings.
      const expectedSearch = routePath === "/setup-check" ? "?probe=1&section=server-health"
        : routePath === "/settings/account" ? "?probe=1&section=account" : "?probe=1";
      expect(dest.search, `legacy redirect ${routePath} search`).toBe(expectedSearch);
      expect(dest.hash, `legacy redirect ${routePath} hash`).toBe("#sec");
      expect(
        registeredCanonicalSamplePaths.has(dest.pathname),
        `legacy redirect ${routePath} targets unregistered path ${dest.pathname}`,
      ).toBe(true);
      expect(
        viewForPath(dest.pathname),
        `legacy redirect ${routePath} targets wrong view (${dest.pathname})`,
      ).toBe(expectedView);
    }

    // 8. Public Trust Center route and catch-all unknown-path route.
    const publicRoute = routesByPath.get(publicTrustCenterPath)!;
    expect(await loadRouteScreenName(publicRoute, publicTrustCenterPath)).toBe("PublicTrustCenterScreen");
    const accessRoute = routesByPath.get(publicTrustCenterAccessPath)!;
    expect(await loadRouteScreenName(accessRoute, publicTrustCenterAccessPath)).toBe("PublicTrustCenterAccessScreen");

    const unknownRoute = routesByPath.get("$")!;
    expect((await runBeforeLoad(unknownRoute, { pathname: "/missing-page" })).ok, "unknown path stays put").toBe(true);
    const unknownLegacy = expectRedirect(
      await runBeforeLoad(unknownRoute, { pathname: "/missing-page", searchStr: "?view=risk-register", hash: "top" }),
      "unknown path with legacy ?view=",
    );
    expect(unknownLegacy).toEqual({ href: "/risk-register#top", replace: true });
  } finally {
    await server.close();
  }
});

test("moves back and forward across routes without reloading the workspace", { tag: "@narrow" }, async ({ page }) => {
  await mockSession(page, () => reviewer);
  await mockChecks(page, reviewer);
  await page.route("**/api/my-work", (route) => route.fulfill({
    json: {
      access: reviewer,
      asOf: "2026-12-03T09:15:00Z",
      dueSoonDays: 7,
      asked: ["engagement"],
      groups: {
        overdue: { total: 0, items: [], nextCursor: null },
        dueSoon: { total: 0, items: [], nextCursor: null },
        upcoming: { total: 0, items: [], nextCursor: null },
        waiting: { total: 0, items: [], nextCursor: null },
        noDate: { total: 0, items: [], nextCursor: null },
      },
    },
  }));
  let documentLoads = 0;
  page.on("load", () => {
    documentLoads += 1;
  });
  await page.goto("/");
  await expect(page).toHaveURL("/my-work");
  await expect(pageHeading(page, "My work")).toBeVisible();

  await followRailLink(await openNavigation(page), "Evidence");
  await expect(page).toHaveURL("/evidence");
  await expect(pageHeading(page, "Evidence")).toBeVisible();
  await followRailLink(await openNavigation(page), "Tests");
  await expect(page).toHaveURL("/tests");
  await expect(pageHeading(page, "Tests")).toBeVisible();

  await page.goBack();
  await expect(page).toHaveURL("/evidence");
  await expect(pageHeading(page, "Evidence")).toBeVisible();
  await page.goBack();
  await expect(page).toHaveURL("/my-work");
  await expect(pageHeading(page, "My work")).toBeVisible();
  await page.goForward();
  await expect(page).toHaveURL("/evidence");
  await expect(pageHeading(page, "Evidence")).toBeVisible();
  expect(documentLoads).toBe(1);

  // A portal URL opened in a tab must still let the member sign out.
  const embeddedReviewer = { ...reviewer, embeddedOrigin: "https://portal.example.org" };
  await mockSession(page, () => embeddedReviewer);
  await mockChecks(page, embeddedReviewer);
  await page.goto("/evidence?embed=1");
  await expect(pageHeading(page, "Evidence")).toBeVisible();
  await (await openNavigation(page)).getByRole("button", { name: /Reviewer/ }).click();
  await expect(page.getByRole("menuitem", { name: "Sign out", exact: true })).toBeEnabled();
});

test("shows the shared denied state when a role opens a route it cannot use", async ({ page }) => {
  await mockSession(page, () => reviewer);
  await mockChecks(page, reviewer);
  let riskReads = 0;
  await page.route(riskPath, (route) => {
    riskReads += 1;
    return route.fulfill({ json: { access: reviewer, risks: [restoreRisk], nextBefore: null } });
  });
  for (const path of ["/risk-register", "/controls", "/github", "/migrations", "/trust-center"]) {
    await page.goto(path);
    await expect(page.getByRole("heading", { name: "View unavailable", exact: true })).toBeVisible();
    await expect(page.getByRole("link", { name: "Go to My work", exact: true })).toHaveAttribute("href", "/my-work");
  }
  expect(riskReads).toBe(0);
});

test("returns to sign-in when the session expires during a risk register query", async ({ page }) => {
  let access: WorkspaceAccess | undefined = operator;
  await mockSession(page, () => access);
  await page.route(riskPath, (route) => {
    // The register opens sorted by rating, and a sorted list is paged by number.
    if (new URL(route.request().url()).searchParams.has("page")) {
      access = undefined;
      return route.fulfill({ status: 401, json: { error: "sign_in_required" } });
    }
    return route.fulfill({ json: { access: operator, risks: [restoreRisk], nextBefore: null, hasMore: true } });
  });
  await page.goto("/risk-register");
  await expect(page.getByRole("table", { name: "Recorded risks" })).toContainText(restoreRisk.title);

  await page.getByRole("navigation", { name: "Risk pages" }).getByRole("button", { name: /next/i }).click();
  await expect(page.getByRole("heading", { name: "Sign in to view risks", exact: true })).toBeVisible();
  await expect(page.getByText(restoreRisk.title, { exact: true })).toHaveCount(0);
});
