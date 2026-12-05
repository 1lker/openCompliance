import { readFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { expect, test, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { Control } from "../src/controls/transport";
import {
  ADOPT_STARTER_CONTROLS_REQUIRES, CHANGE_CONTROL_REQUIRES, changesControl, CREATE_CONTROL_REQUIRES, lacksViewCapability,
  MANAGE_CONTROL_REQUIRES, meets, viewRequirements,
} from "../src/workspace-session/capabilities";
import { person } from "./support/people";

type OpenApi = { paths: Record<string, Record<string, Record<string, unknown>>> };

const webRoot = fileURLToPath(new URL("..", import.meta.url));
const openapi = JSON.parse(readFileSync(join(webRoot, "openapi.json"), "utf8")) as OpenApi;

function contractRequirement(route: string): unknown {
  const [method = "", path = ""] = route.split(" ");
  return openapi.paths[path]?.[method.toLowerCase()]?.["x-required-capability"];
}

test("every view hides by the capability its route requires in the contract", () => {
  const entries = Object.entries(viewRequirements);
  expect(entries.length).toBeGreaterThan(0);
  for (const [view, requirement] of entries) {
    expect(contractRequirement(requirement.route), `${view}: ${requirement.route}`).toBe(requirement.requires);
  }
  expect(contractRequirement("POST /api/controls")).toBe(CREATE_CONTROL_REQUIRES);
  expect(contractRequirement("POST /api/starter-controls/adoptions")).toBe(ADOPT_STARTER_CONTROLS_REQUIRES);
  for (const action of ["revisions", "evidence-links", "manual-evidence", "prowler-evidence", "document-pins"]) {
    expect(contractRequirement(`POST /api/controls/{id}/${action}`), action).toBe(CHANGE_CONTROL_REQUIRES);
  }
  for (const action of ["evidence-requests", "framework-references", "scope-links"]) {
    expect(contractRequirement(`POST /api/controls/{id}/${action}`), action).toBe(MANAGE_CONTROL_REQUIRES);
  }
});

test("every operation in the contract names its required capability", () => {
  const missing: string[] = [];
  for (const [path, item] of Object.entries(openapi.paths)) {
    for (const [method, operation] of Object.entries(item)) {
      const named = operation["x-required-capability"];
      if (typeof named !== "string" || named.length === 0) missing.push(`${method.toUpperCase()} ${path}`);
    }
  }
  expect(missing).toEqual([]);
});

function member(capabilities: WorkspaceAccess["capabilities"]): WorkspaceAccess {
  return { workspaceId: "northwind", memberId: "omar", role: "operator", presets: ["control_owner"], capabilities };
}

test("a member's served capabilities decide which views they see", () => {
  const controlOwner = member([{ capability: "contribution", reach: "own_controls" }]);
  expect(lacksViewCapability(controlOwner, "controls")).toBe(false);
  expect(lacksViewCapability(controlOwner, "members")).toBe(true);
  expect(lacksViewCapability(controlOwner, "connectors")).toBe(true);
  expect(lacksViewCapability(controlOwner, "engagements")).toBe(true);
  expect(meets(controlOwner, CREATE_CONTROL_REQUIRES)).toBe(false);
  expect(meets(controlOwner, MANAGE_CONTROL_REQUIRES)).toBe(false);
  expect(changesControl(controlOwner, { ownerMemberId: "omar" })).toBe(true);
  expect(changesControl(controlOwner, { ownerMemberId: "priya" })).toBe(false);

  const contributor = member([{ capability: "contribution", reach: "assigned_work" }]);
  expect(lacksViewCapability(contributor, "my-work")).toBe(false);
  expect(lacksViewCapability(contributor, "controls")).toBe(true);

  const manager = member([
    { capability: "workspace_administration", reach: "workspace" },
    { capability: "program_management", reach: "workspace" },
    { capability: "contribution", reach: "workspace" },
    { capability: "approval", reach: "workspace" },
  ]);
  for (const view of Object.keys(viewRequirements) as (keyof typeof viewRequirements)[]) {
    expect(lacksViewCapability(manager, view), view).toBe(false);
  }
  expect(meets(manager, CREATE_CONTROL_REQUIRES)).toBe(true);
  expect(changesControl(manager, { ownerMemberId: "priya" })).toBe(true);
});

const controlOwner: WorkspaceAccess = {
  workspaceId: "northwind", memberId: "omar", role: "operator", presets: ["control_owner"],
  capabilities: [{ capability: "contribution", reach: "own_controls" }],
};
const contributor: WorkspaceAccess = {
  workspaceId: "northwind", memberId: "cara", role: "operator", presets: ["contributor"],
  capabilities: [{ capability: "contribution", reach: "assigned_work" }],
};
const ownControl: Control = {
  id: "12", title: "Review privileged access", objective: "Review who holds administrator access.",
  scope: "Production accounts", ownerMemberId: "omar", ownerActive: true, owner: person("omar", "Omar Haddad"),
  applicability: "applicable", applicabilityRationale: null, nextReviewOn: "2027-02-12",
  createdByMemberId: "priya", createdAt: "2026-12-02T12:00:00Z", revision: 1, revisedByMemberId: "priya",
  revisedAt: "2026-12-02T12:00:00Z",
};
const otherControl: Control = {
  ...ownControl, id: "10", title: "Approve production releases", ownerMemberId: "priya", owner: person("priya", "Priya Shah"),
};

async function signedInAs(page: Page, access: WorkspaceAccess) {
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/session", (route) => route.fulfill({ json: access }));
}

async function workspaceNavigation(page: Page) {
  if ((page.viewportSize()?.width ?? 1440) < 1024) {
    await page.getByRole("button", { name: "Open navigation", exact: true }).click();
    return page.getByRole("dialog", { name: "Navigation", exact: true });
  }
  return page.getByRole("navigation", { name: "Workspace navigation", exact: true });
}

test("a control owner changes only their own controls and sees no workspace administration", async ({ page }) => {
  await signedInAs(page, controlOwner);
  await page.route(/\/api\/controls(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: controlOwner, controls: [ownControl, otherControl], nextBefore: null } }));

  await page.goto("/?view=controls");
  await expect(page.getByRole("button", { name: otherControl.title })).toBeVisible();
  await expect(page.getByRole("button", { name: "New control", exact: true })).toHaveCount(0);

  await page.getByRole("button", { name: otherControl.title }).click();
  const other = page.getByRole("region", { name: otherControl.title, exact: true });
  await expect(other.getByRole("button", { name: "View revision history", exact: true })).toBeVisible();
  await expect(other.getByRole("button", { name: "Edit control", exact: true })).toHaveCount(0);

  await page.getByRole("button", { name: ownControl.title }).click();
  const own = page.getByRole("region", { name: ownControl.title, exact: true });
  await expect(own.getByRole("button", { name: "Edit control", exact: true })).toBeVisible();

  const navigation = await workspaceNavigation(page);
  await expect(navigation.getByRole("link", { name: "Controls" })).toBeVisible();
  for (const hidden of ["Members", "Connectors", "GitHub connection", "Audit engagements"]) {
    await expect(navigation.getByRole("link", { name: hidden, exact: true }), hidden).toHaveCount(0);
  }
});

test("a contributor who opens a view beyond their work is sent to their work list", async ({ page }) => {
  await signedInAs(page, contributor);
  await page.goto("/members");
  await expect(page.getByRole("heading", { name: "View unavailable", exact: true })).toBeVisible();
  await expect(page.getByRole("link", { name: "Go to my work", exact: true })).toHaveAttribute("href", "/my-work");
  const navigation = await workspaceNavigation(page);
  await expect(navigation.getByRole("link", { name: "My work" })).toBeVisible();
  await expect(navigation.getByRole("link", { name: "Controls", exact: true })).toHaveCount(0);
});
