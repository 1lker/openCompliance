import { expect, test, type Page } from "@playwright/test";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import ts from "typescript";
import type { WorkspaceAccess } from "../src/api";
import type { components } from "../src/generated/schema";
import { homePath, viewPaths } from "../src/routes/paths";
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
  await page.getByRole("button", { name: "Open navigation", exact: true }).click();
  return page.getByRole("dialog", { name: "Navigation", exact: true });
}

const viewPathTable: Record<string, string> = viewPaths;

function resolveRoutePathExpression(expr: ts.Expression): string | null {
  if (ts.isStringLiteral(expr) || ts.isNoSubstitutionTemplateLiteral(expr)) return expr.text;
  if (ts.isIdentifier(expr) && expr.text === "homePath") return homePath;
  if (ts.isPropertyAccessExpression(expr) && ts.isIdentifier(expr.expression) && expr.expression.text === "viewPaths") {
    return viewPathTable[expr.name.text] ?? null;
  }
  if (ts.isElementAccessExpression(expr) && ts.isIdentifier(expr.expression) && expr.expression.text === "viewPaths") {
    const arg = expr.argumentExpression;
    if (ts.isStringLiteral(arg) || ts.isNoSubstitutionTemplateLiteral(arg)) {
      return viewPathTable[arg.text] ?? null;
    }
  }
  return null;
}

test("opens every workspace view at its own path (1/6)", () => {
  const routerPath = fileURLToPath(new URL("../src/routes/router.tsx", import.meta.url));
  const source = ts.createSourceFile(routerPath, readFileSync(routerPath, "utf8"), ts.ScriptTarget.Latest, true, ts.ScriptKind.TSX);
  const declaredPaths = new Map<string, string>();
  const registeredChildren = new Set<string>();

  function visit(node: ts.Node) {
    if (ts.isVariableDeclaration(node) && ts.isIdentifier(node.name) && node.initializer && ts.isCallExpression(node.initializer)) {
      const callee = node.initializer.expression;
      if (ts.isIdentifier(callee) && callee.text === "createRoute") {
        const arg = node.initializer.arguments[0];
        if (arg && ts.isObjectLiteralExpression(arg)) {
          for (const prop of arg.properties) {
            if (ts.isPropertyAssignment(prop) && ts.isIdentifier(prop.name) && prop.name.text === "path") {
              const resolved = resolveRoutePathExpression(prop.initializer);
              if (resolved !== null) declaredPaths.set(node.name.text, resolved);
            }
          }
        }
      } else if (ts.isIdentifier(callee) && callee.text === "legacyRedirectRoute") {
        const fromArg = node.initializer.arguments[0];
        const resolved = fromArg ? resolveRoutePathExpression(fromArg) : null;
        if (resolved !== null) declaredPaths.set(node.name.text, resolved);
      }
    }
    if (
      ts.isCallExpression(node)
      && ts.isPropertyAccessExpression(node.expression)
      && ts.isIdentifier(node.expression.expression)
      && node.expression.expression.text === "rootRoute"
      && node.expression.name.text === "addChildren"
    ) {
      const list = node.arguments[0];
      if (list && ts.isArrayLiteralExpression(list)) {
        for (const elem of list.elements) {
          if (ts.isIdentifier(elem)) registeredChildren.add(elem.text);
        }
      }
    }
    ts.forEachChild(node, visit);
  }
  visit(source);

  const registeredPaths = new Set<string>();
  for (const childName of registeredChildren) {
    const resolved = declaredPaths.get(childName);
    if (resolved !== null && resolved !== undefined) registeredPaths.add(resolved);
  }
  expect(registeredPaths.has(homePath), `missing home route at ${homePath}`).toBe(true);
  for (const [view, path] of Object.entries(viewPaths)) {
    expect(registeredPaths.has(path), `the ${view} view has no route at ${path}`).toBe(true);
  }
});

test("redirects a legacy view link to its path with every parameter and no extra history entry", async ({ page }) => {
  await mockSession(page, () => undefined);
  await page.goto("/risk-register");
  await expect(signInHeading(page, "Sign in to view the risk register")).toBeVisible();

  await page.goto("/?view=controls&control=701&revision=2");
  await expect(page).toHaveURL("/controls?control=701&revision=2");
  await page.goBack();
  await expect(page).toHaveURL("/risk-register");

  await page.goto("/?view=evidence&check=chk-1&revision=sha256%3Aabc&exception=41");
  await expect(page).toHaveURL("/evidence?check=chk-1&revision=sha256%3Aabc&exception=41");

  await page.goto("/missing-page?view=risk-register");
  await expect(page).toHaveURL("/risk-register");
  await expect(signInHeading(page, "Sign in to view the risk register")).toBeVisible();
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

  await page.getByRole("button", { name: "Load older risks", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Sign in to view the risk register", exact: true })).toBeVisible();
  await expect(page.getByText(restoreRisk.title, { exact: true })).toHaveCount(0);
});

