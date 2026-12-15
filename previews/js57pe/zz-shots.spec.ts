// Temporary screenshot spec for side-by-sides (not committed). Copy into apps/web/tests/ and run with
// SHOT_DIR=<dir> pnpm test tests/zz-shots.spec.ts --project=chromium-1440 --trace off (and chromium-360).
import { test, type Page } from "@playwright/test";
import type { Check, WorkspaceAccess } from "../src/api";
import type { paths } from "../src/generated/schema";
import { routeChecks } from "./support/checkRoutes";

type ReviewResponse = paths["/api/checks/{id}/review"]["get"]["responses"][200]["content"]["application/json"];
const dir = process.env.SHOT_DIR ?? "shots";
const reviewer = { workspaceId: "example", memberId: "reviewer", role: "reviewer" } satisfies WorkspaceAccess;
const check = {
  id: "raw-capture", title: "Captured approval", description: "Synthetic evidence fixture.",
  repository: "example/dispatch", checkedAt: "2026-11-25T12:00:00Z", status: "passed",
  rule: "Independent approval is required.", observations: [], bundleAvailable: true,
} satisfies Check;

async function shot(page: Page, name: string) {
  const width = page.viewportSize()?.width ?? 0;
  await page.screenshot({ path: `${dir}/${name}-${width}.png` });
}

test("check page with one extra action", async ({ page }) => {
  await routeChecks(page, (route) => route.fulfill({ json: { checks: [check], access: reviewer } }));
  await page.route("**/api/session", (route) => route.fulfill({ json: reviewer }));
  await page.route("**/api/checks/*/review", (route) => {
    const payload: ReviewResponse = {
      workspaceId: "example", memberId: "reviewer", role: "reviewer", checkId: check.id,
      evidenceRevisionDigest: "sha256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
      disposition: "pending_review", currentDisposition: null, dispositionHistory: [], followUps: [], evidence: check,
    };
    return route.fulfill({ json: payload });
  });
  await page.goto("/evidence?check=raw-capture");
  await page.getByRole("button", { name: "Download evidence", exact: true }).waitFor();
  await page.waitForTimeout(500);
  await shot(page, "check-actions");
});

test("my work row of a finding whose owner may not act", async ({ page }) => {
  const manager: WorkspaceAccess = {
    workspaceId: "northwind", memberId: "mia", role: "operator", presets: ["compliance_manager"],
    capabilities: [
      { capability: "program_management", reach: "workspace" }, { capability: "contribution", reach: "workspace" },
      { capability: "approval", reach: "workspace" },
    ],
  };
  const empty = { total: 0, items: [], nextCursor: null };
  const row = {
    kind: "finding", primaryAction: "assign_remediation", id: "finding-tls", parentId: null, revision: null,
    checkId: null, evidenceRevisionDigest: null, title: "Disable TLS 1.1 on legacy payment ingress", detail: null,
    dueOn: null, waitingSince: "2026-12-02", count: 1,
    owner: { id: "cara", displayName: "Cara Diaz", active: true }, ownerActive: false,
  };
  await page.route("**/api/**", (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/session", (route) => route.fulfill({ json: manager }));
  await page.route(/\/api\/my-work(?:\?|$)/, (route) => route.fulfill({ json: {
    access: manager, asOf: "2026-12-06T12:00:00Z", dueSoonDays: 7, asked: ["finding", "remediation_task"],
    groups: { overdue: empty, dueSoon: empty, upcoming: empty, noDate: empty,
      waiting: { total: 1, items: [row], nextCursor: null } },
  } }));
  await page.goto("/my-work");
  await page.getByText("Disable TLS 1.1 on legacy payment ingress").first().waitFor();
  await page.waitForTimeout(500);
  await shot(page, "my-work-other-owner");
});
