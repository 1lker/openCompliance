import { expect, test, type Page, type Request } from "@playwright/test";
import { navigationToggle } from "./support/workspaceNavigation";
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
  id: "29", title: "Restore job can miss its window", riskStatement: "A stalled job can delay data recovery.",
  ownerMemberId: "priya-shah", ownerActive: true, owner: priya, scopeEntries: [], likelihood: "medium", impact: "high",
  treatment: null, exceptions: [], createdAt: "2026-12-01T10:11:12Z", createdByMemberId: "priya-shah", createdBy: priya,
  revision: 1, revisedAt: "2026-12-01T10:11:12Z", revisedByMemberId: "priya-shah", revisedBy: priya, acceptance: null,
  ownerAcceptance: null,
};
const vendorRisk: Risk = { ...restoreRisk, id: "17", title: "Payroll vendor loses access logs" };
// A screen's module: its source file on the dev server, its own chunk in a production build.
const riskRegisterScreenModule = /\/(?:src\/routes\/screens\/RiskRegisterScreen\.tsx|assets\/RiskRegisterScreen-[\w-]+\.js)(?:\?|$)/;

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

function signInHeading(page: Page, name: string) {
  return page.getByRole("heading", { name, exact: true });
}

async function openNavigation(page: Page) {
  if ((page.viewportSize()?.width ?? 1440) >= 1024) {
    return page.getByRole("navigation", { name: "Workspace navigation", exact: true });
  }
  await navigationToggle(page).click();
  return page.getByRole("dialog", { name: "Navigation", exact: true });
}

/** Resolves once a screen's module and every script loading with it have arrived. */
function screenCodeLoaded(page: Page, screenModule: RegExp) {
  const loading = new Set<Request>();
  page.on("request", (request) => {
    if (request.resourceType() === "script") loading.add(request);
  });
  page.on("requestfinished", (request) => loading.delete(request));
  page.on("requestfailed", (request) => loading.delete(request));
  const screen = page.waitForResponse(screenModule);
  return async () => {
    await screen;
    await expect.poll(() => loading.size).toBe(0);
  };
}

async function countRiskReads(page: Page) {
  const reads = { count: 0 };
  await page.route(riskPath, (route) => {
    reads.count += 1;
    return route.fulfill({ json: { access: operator, risks: [restoreRisk], nextBefore: null } });
  });
  return reads;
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
      const expectedSearch = routePath === "/setup-check" ? "?probe=1&section=server-health" : "?probe=1";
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

test("redirects a legacy view link to its path with every parameter and no extra history entry", async ({ page }) => {
  await mockSession(page, () => undefined);
  await page.goto("/risk-register");
  await expect(signInHeading(page, "Sign in to view risks")).toBeVisible();

  await page.goto("/?view=controls&control=701&revision=2");
  await expect(page).toHaveURL("/controls?control=701&revision=2");
  await page.goBack();
  await expect(page).toHaveURL("/risk-register");

  await page.goto("/?view=evidence&check=chk-1&revision=sha256%3Aabc&exception=41");
  await expect(page).toHaveURL("/evidence?check=chk-1&revision=sha256%3Aabc&exception=41");

  await page.goto("/missing-page?view=risk-register");
  await expect(page).toHaveURL("/risk-register");
  await expect(signInHeading(page, "Sign in to view risks")).toBeVisible();
});

test("handles /roadmap, which has no page any more, the way it handles any unknown path", async ({ page }) => {
  let access: WorkspaceAccess | undefined;
  await mockSession(page, () => access);
  await mockChecks(page, operator);
  for (const member of [undefined, operator]) {
    access = member;
    const signedIn = member !== undefined;
    const landed: string[] = [];
    for (const path of ["/missing-page", "/roadmap"]) {
      await page.goto(path);
      await expect(page.getByRole("heading", { level: 1 }).first()).toBeVisible();
      expect(new URL(page.url()).pathname, `${path}, signed ${signedIn ? "in" : "out"}`).toBe(path);
      if (signedIn) {
        await expect(page.getByRole("heading", { level: 1, name: "Page not found", exact: true })).toBeVisible();
        await expect(page).toHaveTitle(/^Page not found · /);
      }
      await expect(page.getByRole("heading", { name: "Roadmap" })).toHaveCount(0);
      await expect(page.getByRole("link", { name: "Roadmap" })).toHaveCount(0);
      landed.push((await page.getByRole("heading", { level: 1 }).first().textContent()) ?? "");
    }
    expect(landed[1], `/roadmap lands where /missing-page does, signed ${signedIn ? "in" : "out"}`).toBe(landed[0]);
  }
});

test("keeps the page and shows the route failure state when a screen's code fails to load", async ({ page }) => {
  await mockSession(page, () => operator);
  await mockChecks(page, operator);
  await page.route(riskRegisterScreenModule, (route) => route.abort());
  await page.goto("/risk-register");
  await expect(page.getByRole("main").getByRole("alert")).toBeVisible();
  await expect(page).toHaveURL("/risk-register");
  expect(await page.evaluate(() => (performance.getEntriesByType("navigation")[0] as PerformanceNavigationTiming).type))
    .toBe("navigate");
});

test("leaves a screen whose code is still loading for the address the user opens", async ({ page }) => {
  await mockSession(page, () => undefined);
  await page.route(riskRegisterScreenModule, () => undefined);
  const screenRequested = page.waitForRequest(riskRegisterScreenModule);
  await page.goto("/risk-register", { waitUntil: "commit" });
  await screenRequested;
  await page.goto("/?view=controls&control=701&revision=2");
  await expect(page).toHaveURL("/controls?control=701&revision=2");
});

test("moves back and forward across routes without reloading the workspace", { tag: "@webkit" }, async ({ page }) => {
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

  await (await openNavigation(page)).getByRole("link", { name: "Evidence", exact: true }).click();
  await expect(page).toHaveURL("/evidence");
  await expect(pageHeading(page, "Evidence")).toBeVisible();
  await (await openNavigation(page)).getByRole("link", { name: "Tests", exact: true }).click();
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
    if (new URL(route.request().url()).searchParams.has("before")) {
      access = undefined;
      return route.fulfill({ status: 401, json: { error: "sign_in_required" } });
    }
    return route.fulfill({ json: { access: operator, risks: [restoreRisk], nextBefore: restoreRisk.id } });
  });
  await page.goto("/risk-register");
  await expect(page.getByRole("table", { name: "Recorded risks" })).toContainText(restoreRisk.title);

  await page.getByRole("navigation", { name: "Risk pages" }).getByRole("button", { name: /next/i }).click();
  await expect(page.getByRole("heading", { name: "Sign in to view risks", exact: true })).toBeVisible();
  await expect(page.getByText(restoreRisk.title, { exact: true })).toHaveCount(0);
});

test("keeps the risks read last under the failure and retries the next page in place", async ({ page }) => {
  await mockSession(page, () => operator);
  let olderAvailable = false;
  let olderReads = 0;
  await page.route(riskPath, (route) => {
    if (!new URL(route.request().url()).searchParams.has("before")) {
      return route.fulfill({ json: { access: operator, risks: [restoreRisk], nextBefore: restoreRisk.id } });
    }
    olderReads += 1;
    return olderAvailable
      ? route.fulfill({ json: { access: operator, risks: [vendorRisk], nextBefore: null } })
      : route.fulfill({ status: 503, json: { error: "unavailable" } });
  });
  await page.goto("/risk-register");
  const risks = page.getByRole("table", { name: "Recorded risks" });
  await expect(risks).toContainText(restoreRisk.title);

  const pages = page.getByRole("navigation", { name: "Risk pages" });
  await pages.getByRole("button", { name: /next/i }).click();
  const retry = page.getByRole("button", { name: "Retry", exact: true });
  await expect(retry).toBeVisible();
  await expect(risks).toContainText(restoreRisk.title);
  // The failure and Retry sit where the pager is, under the rows read last, and the pager stays.
  await expect(pages).toBeVisible();
  // A 503 is read once more on its own before the failure shows.
  expect(olderReads).toBe(2);

  olderAvailable = true;
  await retry.click();
  await expect(risks).toContainText(vendorRisk.title);
  await expect(risks).not.toContainText(restoreRisk.title);
  await expect(retry).toHaveCount(0);
  await expect(page).toHaveURL(/page=2/);
});

test("lists the risks on a direct link when the session answers after the screen's code has loaded", async ({ page }) => {
  // The screen is ready before the session is, so it renders and starts its read in the same update that signs the member in.
  const codeLoaded = screenCodeLoaded(page, riskRegisterScreenModule);
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/session", async (route) => {
    await codeLoaded();
    return route.fulfill({ json: operator });
  });
  const reads = await countRiskReads(page);
  await page.goto("/risk-register");
  await expect(page.getByRole("table", { name: "Recorded risks" })).toContainText(restoreRisk.title);
  expect(reads.count).toBe(1);
});

test("lists the risks when the risk register is opened from the navigation", async ({ page }) => {
  await mockSession(page, () => operator);
  await mockChecks(page, operator);
  const reads = await countRiskReads(page);
  await page.goto("/");
  await expect(pageHeading(page, "Home")).toBeVisible();
  await (await openNavigation(page)).getByRole("link", { name: "Risks", exact: true }).click();
  await expect(page).toHaveURL("/risk-register");
  await expect(page.getByRole("table", { name: "Recorded risks" })).toContainText(restoreRisk.title);
  expect(reads.count).toBe(1);
});
