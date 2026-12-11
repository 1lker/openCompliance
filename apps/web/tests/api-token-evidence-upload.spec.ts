import { expect, test, type Locator, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { components } from "../src/generated/schema";

type Row = components["schemas"]["ApiTokenRow"];
type Create = components["schemas"]["CreateApiToken"];
type Control = components["schemas"]["ApiTokenControl"];
type EvidenceRequest = components["schemas"]["ApiTokenEvidenceRequest"];

const tokensPath = /\/api\/api-tokens(?:\?|$)/;
const requestTargetsPath = /\/api\/api-tokens\/upload-targets\/evidence-requests(?:\?|$)/;
const controlTargetsPath = /\/api\/api-tokens\/upload-targets\/controls(?:\?|$)/;
const operator = { workspaceId: "token-upload-fixture", memberId: "owner", role: "operator" } satisfies WorkspaceAccess;
const olivia = { id: "owner", displayName: "Olivia Operator", active: true };
const expiry = { defaultExpiresOn: "2027-01-05", earliestExpiresOn: "2026-12-07", latestExpiresOn: "2027-12-07" };
const value = `oct_9f8e7d6c5b4a3921_${"c".repeat(64)}`;

const access: Control = { id: "12", title: "Quarterly access review" };
const accessRequest: EvidenceRequest = {
  id: "21", controlId: access.id, controlTitle: access.title, prompt: "Upload the signed March access review.",
};

function token(id: string, name: string, over: Partial<Row>): Row {
  return {
    id, name, scopes: ["upload_evidence"], hint: value.slice(0, 20), state: "active", customRules: [], controls: [],
    evidenceRequests: [], createdBy: olivia, createdAt: "2026-12-06T10:00:00Z", expiresAt: "2027-01-05T00:00:00Z",
    lastUsedAt: null, revokedAt: null, revokedBy: null, ...over,
  };
}

function requestBox(drawer: Locator, request: EvidenceRequest) {
  return drawer.getByRole("group", { name: /^Evidence requests/ }).getByRole("checkbox", { name: new RegExp(request.controlTitle) });
}

function createButton(drawer: Locator) {
  return drawer.getByRole("button", { name: "Create API token" });
}

async function finish(page: Page) {
  const valueDialog = page.getByRole("alertdialog", { name: "New API token" });
  await valueDialog.getByRole("checkbox", { name: "I stored this API token" }).check();
  await valueDialog.getByRole("button", { name: "Done" }).click();
  await expect(valueDialog).toBeHidden();
}

test("upload scope and target lists follow the member's served capabilities", async ({ page }) => {
  const pureAdmin: WorkspaceAccess = {
    workspaceId: operator.workspaceId, memberId: "admin-only", role: "operator", presets: ["administrator"],
    capabilities: [{ capability: "workspace_administration", reach: "workspace" }],
  };
  const adminContributor: WorkspaceAccess = {
    workspaceId: operator.workspaceId, memberId: "admin-contrib", role: "operator",
    presets: ["administrator", "contributor"],
    capabilities: [
      { capability: "workspace_administration", reach: "workspace" },
      { capability: "contribution", reach: "assigned_work" },
    ],
  };
  let currentAccess: WorkspaceAccess = pureAdmin;
  await page.route("**/api/session", (route) => route.fulfill({ json: currentAccess }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  const writes: Create[] = [];
  await page.route(tokensPath, (route) => {
    if (route.request().method() === "POST") {
      const body: Create = route.request().postDataJSON();
      writes.push(body);
      const created = token("19", body.name, {
        scopes: body.scopes,
        evidenceRequests: (body.evidenceRequests ?? []).map(() => accessRequest),
        expiresAt: `${body.expiresOn}T00:00:00Z`,
      });
      return route.fulfill({ json: { access: currentAccess, token: created, value } });
    }
    return route.fulfill({ json: { access: currentAccess, tokens: [], nextAfter: null, expiry, requestsPerMinute: 60 } });
  });
  let controlCalls = 0;
  let requestCalls = 0;
  await page.route(controlTargetsPath, (route) => {
    controlCalls += 1;
    return route.fulfill({ status: 403, json: { error: "role_not_allowed" } });
  });
  await page.route(requestTargetsPath, (route) => {
    requestCalls += 1;
    return route.fulfill({ json: { access: currentAccess, evidenceRequests: [accessRequest], nextAfter: null } });
  });

  // Pure Administrator sees no Upload evidence scope and calls neither target list.
  await page.goto("/tokens");
  await page.getByRole("button", { name: "Create API token", exact: true }).click();
  const adminDrawer = page.getByRole("dialog", { name: "Create API token", exact: true });
  await expect(adminDrawer.getByRole("checkbox", { name: /Read status/ })).toBeVisible();
  await expect(adminDrawer.getByRole("checkbox", { name: /Upload evidence/ })).toHaveCount(0);
  expect(controlCalls).toBe(0);
  expect(requestCalls).toBe(0);

  // Administrator + Contributor sees Upload evidence and Evidence requests only, never fetches Controls.
  currentAccess = adminContributor;
  await page.goto("/tokens");
  await page.getByRole("button", { name: "Create API token", exact: true }).click();
  const contribDrawer = page.getByRole("dialog", { name: "Create API token", exact: true });
  await contribDrawer.getByRole("textbox", { name: /Name/ }).fill("Contributor uploader");
  await contribDrawer.getByRole("checkbox", { name: /Read status/ }).uncheck();
  await contribDrawer.getByRole("checkbox", { name: /Upload evidence/ }).check();
  await expect(requestBox(contribDrawer, accessRequest)).toBeVisible();
  await expect(contribDrawer.getByRole("group", { name: /^Controls/ })).toHaveCount(0);
  expect(controlCalls).toBe(0);
  expect(requestCalls).toBe(1);
  await requestBox(contribDrawer, accessRequest).check();
  await createButton(contribDrawer).click();
  await finish(page);
  expect(writes).toHaveLength(1);
  expect(writes[0]).toMatchObject({ scopes: ["upload_evidence"], evidenceRequests: [accessRequest.id], controls: [] });
});
