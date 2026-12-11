import { execFileSync } from "node:child_process";
import { readFile } from "node:fs/promises";
import { expect, test, type Page } from "@playwright/test";
import type { components } from "../src/generated/schema";
import { scanAccessibility } from "./support/accessibility";
import { notifications } from "./support/toast";
import { chooseAuditType } from "./support/engagementAssurance";
import { chooseEvidenceTypes } from "./support/engagementPicker";

const project = process.env.OPEN_COMPLIANCE_AUDIT_TEST_PROJECT;
const repoRoot = new URL("../../../", import.meta.url);

test.use({ trace: "off", screenshot: "off", video: "off" });
test.skip(!project, "Run scripts/test-audit-workspace.sh for the isolated Docker Compose stack.");

function compose(service: string, command: string[]): string {
  if (!project || !/^[a-zA-Z0-9_-]+$/.test(project)) {
    throw new Error("An isolated Compose project is required");
  }
  return execFileSync("docker", ["compose", "-p", project, "exec", "-T", service, ...command], {
    cwd: repoRoot,
    encoding: "utf8",
  }).trim();
}

function issueCode(workspace: string, member: string, role: "operator" | "reviewer" | "tester"): string {
  const issued = compose("app", ["open-compliance-api", "issue-access", workspace, member, role]);
  if (!/^[0-9a-f]{64}$/.test(issued)) throw new Error("Expected one 64-hex access code");
  return issued;
}

async function expectNoHorizontalOverflow(page: Page) {
  const dimensions = await page.evaluate(() => ({
    content: document.documentElement.scrollWidth,
    viewport: document.documentElement.clientWidth,
  }));
  expect(dimensions.content).toBeLessThanOrEqual(dimensions.viewport);
}

async function expectZeroAxeViolations(page: Page) {
  const accessibility = await scanAccessibility(page, (axe) =>
    axe.withTags(["wcag2a", "wcag2aa", "wcag21aa", "wcag22aa"]));
  expect(
    accessibility.violations.map(({ id, nodes }) => ({
      id,
      nodes: nodes.map(({ html, failureSummary }) => ({ html, failureSummary })),
    })),
  ).toEqual([]);
}

async function openNavigation(page: Page) {
  const compact = (page.viewportSize()?.width ?? 1440) < 1024;
  if (!compact) {
    const sidebar = page.getByRole("navigation", { name: "Workspace navigation", exact: true });
    await expect(sidebar).toBeVisible();
    return sidebar;
  }
  const toggle = page.getByRole("button", { name: "Open navigation", exact: true });
  await expect(toggle).toBeVisible();
  await toggle.click();
  const drawer = page.getByRole("dialog", { name: "Navigation", exact: true });
  await expect(drawer).toBeVisible();
  return drawer;
}

async function signInUi(
  page: Page,
  path: string,
  workspace: string,
  member: string,
  role: "operator" | "reviewer" | "tester",
) {
  const code = issueCode(workspace, member, role);
  await page.goto(path);
  const input = page.getByLabel("Access code");
  await expect(input).toBeVisible();
  await input.fill(code);
  await input.press("Enter");
}

test("assigned tester reports and auditor reviews only selected evidence in Compose", { tag: "@matrix" }, async ({
  browser,
  baseURL,
  viewport,
}, info) => {
  test.slow();
  const suffix = info.project.name;
  const findingTitle = `E2E TLS check ${suffix}`;
  const engagementTitle = `E2E Audit ${suffix}`;
  const digestR1 = `sha256:${"d".repeat(64)}`;
  const digestR2 = `sha256:${"e".repeat(64)}`;

  const operatorContext = await browser.newContext({ baseURL, viewport });
  const testerContext = await browser.newContext({ baseURL, viewport });
  const auditorContext = await browser.newContext({ baseURL, viewport });

  try {
    const opPage = await operatorContext.newPage();
    const testerPage = await testerContext.newPage();
    const audPage = await auditorContext.newPage();

    // 1. Operator creates a new External Finding in alpha assigned to alpha-tester
    await signInUi(opPage, "/?view=findings", "alpha", "alpha-operator", "operator");
    const compact = (viewport?.width ?? 1440) < 1024;
    await expect(opPage.getByRole("heading", { name: compact ? "Audits" : "External findings", exact: true, level: 1 })).toBeVisible();

    await opPage.getByRole("button", { name: "New finding", exact: true }).click();
    await opPage.getByRole("textbox", { name: /^Title/ }).fill(findingTitle);
    await opPage.getByRole("textbox", { name: /^Scope/ }).fill("Verify TLS 1.2+ cipher suite enforcement across public edge.");
    await opPage.getByRole("combobox", { name: /^Tester/ }).click();
    await opPage.getByRole("option", { name: /^alpha-tester\b/ }).click();
    await opPage.getByRole("combobox", { name: /^Remediation owner/ }).click();
    await opPage.getByRole("option", { name: /^alpha-operator\b/ }).click();
    await opPage.getByRole("button", { name: "Create finding", exact: true }).click();

    await expect(opPage.getByRole("heading", { name: findingTitle, exact: true, level: 2 })).toBeVisible();
    const findingId = new URL(opPage.url()).searchParams.get("finding") ?? "";
    expect(findingId).toBeTruthy();

    // 2. External Tester signs in at `/`, lands on My work, opens External findings, records Original report + Retest
    await signInUi(testerPage, "/", "alpha", "alpha-tester", "tester");
    await expect(testerPage).toHaveURL("/my-work");
    await expect(testerPage.getByRole("heading", { name: "My work", exact: true, level: 1 })).toBeVisible();
    const testerNav = await openNavigation(testerPage);
    await testerNav.getByRole("link", { name: "Audits", exact: true }).click();
    await expect(testerPage).toHaveURL("/audits/findings");
    await expect(testerPage.getByRole("heading", { name: "External findings", exact: true, level: 1 })).toBeVisible();

    await testerPage.getByRole("button", { name: new RegExp(findingTitle) }).click();
    await expect(testerPage.getByRole("heading", { name: findingTitle, exact: true, level: 2 })).toBeVisible();

    await testerPage.getByLabel("Assessed on (UTC date)").fill("2026-01-14");
    await testerPage.getByLabel("External document reference").fill(`e2e-orig-${suffix}.pdf`);
    await testerPage.getByLabel("Document SHA-256 digest").fill(digestR1);
    await testerPage.getByLabel("Report summary").fill("Original test confirmed legacy cipher still enabled.");
    await testerPage.getByRole("button", { name: "Record original report", exact: true }).click();

    await expect(testerPage.getByText("Revision 1", { exact: true })).toBeVisible();
    await expect(
      testerPage.getByLabel("Report history").getByText("Finding confirmed", { exact: true }),
    ).toBeVisible();

    await testerPage.getByRole("radio", { name: /Resolved/ }).check();
    await testerPage.getByLabel("Assessed on (UTC date)").fill("2026-01-18");
    await testerPage.getByLabel("External document reference").fill(`e2e-retest-${suffix}.pdf`);
    await testerPage.getByLabel("Document SHA-256 digest").fill(digestR2);
    await testerPage.getByLabel("Report summary").fill("Retest verified legacy cipher disabled across all edges.");
    await testerPage.getByRole("button", { name: "Record retest", exact: true }).click();

    await expect(testerPage.getByText("Revision 2", { exact: true })).toBeVisible();
    await expect(testerPage.getByText("2 revisions loaded", { exact: true })).toBeVisible();
    await expectZeroAxeViolations(testerPage);
    await expectNoHorizontalOverflow(testerPage);

    const findingPath = `/api/external-findings/${encodeURIComponent(findingId)}`;
    const operatorFindingResponse = await operatorContext.request.get(findingPath);
    expect(operatorFindingResponse.status()).toBe(200);
    const finding: components["schemas"]["FindingDetails"] = await operatorFindingResponse.json();
    expect(finding.testerMemberId).toBe("alpha-tester");
    expect(finding.reports).toMatchObject([
      { revisionNumber: 2, outcome: "resolved", documentDigest: digestR2 },
      { revisionNumber: 1, outcome: "finding_confirmed", documentDigest: digestR1 },
    ]);
    const [selectedReport, unselectedReport] = finding.reports;
    if (!selectedReport || !unselectedReport) throw new Error("Expected both saved report revisions");

    // 3. Operator navigates to Audit engagements and creates an engagement pinning a check + the new report
    const opNav = await openNavigation(opPage);
    await opNav.getByRole("link", { name: "Audits", exact: true }).click();
    await expect(opPage).toHaveURL("/audits/engagements");
    await expect(opPage.getByRole("heading", { name: compact ? "Audits" : "Audit engagements", exact: true, level: 1 })).toBeVisible();

    await opPage.getByRole("button", { name: "New engagement", exact: true }).click();
    const drawer = opPage.getByRole("dialog", { name: "Create audit engagement" });
    await drawer.getByLabel("Engagement title").fill(engagementTitle);
    await chooseAuditType(opPage);
    await drawer.getByLabel("Audit period start").fill("2026-01-10");
    await drawer.getByLabel("Audit period end").fill("2026-01-20");
    await drawer.getByLabel("Access starts").fill("2026-12-01");
    await drawer.getByLabel("Access ends").fill("2027-12-31");

    await drawer.getByRole("checkbox", { name: "Alpha in-window passed check", exact: true }).click();
    await expect(drawer.getByRole("button", { name: "Remove Alpha in-window passed check", exact: true })).toBeVisible();

    await chooseEvidenceTypes(opPage, ["External report"], drawer);
    const reportRow = drawer.getByRole("table", { name: "Evidence records", exact: true })
      .getByRole("row")
      .filter({ hasText: `e2e-retest-${suffix}.pdf` });
    await expect(reportRow).toContainText(findingTitle);
    await expect(reportRow).toContainText("Resolved");
    await reportRow.getByRole("checkbox").check();

    await expect(drawer.getByRole("heading", { name: "Evidence", exact: true })).toBeVisible();
    await drawer.getByRole("button", { name: "Create engagement", exact: true }).click();

    await expect(opPage.getByRole("heading", { name: engagementTitle, exact: true, level: 1 })).toBeVisible();
    await expect(opPage.getByRole("region", { name: "Overview", exact: true }).getByRole("link", { name: "Selected evidence", exact: true })).toBeVisible();
    const engagementId = new URL(opPage.url()).searchParams.get("engagement") ?? "";
    expect(engagementId).toBeTruthy();

    // 4. Engagement Auditor inspects pinned evidence strictly via engagement routes
    const forbiddenAuditorRequests: string[] = [];
    audPage.on("request", (req) => {
      const path = new URL(req.url()).pathname;
      if (/^\/api\/checks\/[^/]+\/review/.test(path) || path.startsWith("/api/external-findings")) {
        forbiddenAuditorRequests.push(path);
      }
    });

    await signInUi(audPage, `/?view=engagements&engagement=${encodeURIComponent(engagementId)}&section=evidence`, "alpha", "alpha-auditor", "reviewer");
    await expect(audPage.getByRole("heading", { name: engagementTitle, exact: true, level: 1 })).toBeVisible();
    await expect(audPage.getByRole("heading", { name: "Selected evidence (2)", exact: true })).toBeVisible();

    const audSelected = audPage.getByRole("region", { name: "Selected evidence (2)", exact: true });
    await audSelected.getByRole("link", { name: "Alpha in-window passed check", exact: true }).click();
    await expect(audPage.getByText("Pull request #42 approved on head commit.", { exact: true })).toBeVisible();

    await audSelected.getByRole("link", { name: new RegExp(findingTitle) }).click();
    await expect(audPage.getByText("Retest verified legacy cipher disabled across all edges.", { exact: true })).toBeVisible();

    const engagementPath = `/api/audit-engagements/${encodeURIComponent(engagementId)}`;
    const reportPath = (reportId: string) =>
      `${engagementPath}/findings/${encodeURIComponent(findingId)}/reports/${encodeURIComponent(reportId)}`;
    const selectedResponse = await auditorContext.request.get(reportPath(selectedReport.id));
    expect(selectedResponse.status()).toBe(200);
    expect(await selectedResponse.json()).toMatchObject({ report: selectedReport });
    const deniedResponse = await auditorContext.request.get(reportPath(unselectedReport.id));
    expect(deniedResponse.status()).toBe(404);
    expect(await deniedResponse.json()).toEqual({ error: "not_found" });

    await audPage.getByRole("button", { name: "Record disposition", exact: true }).click();
    const dispDialog = audPage.getByRole("dialog", { name: "Record disposition" });
    await dispDialog.getByRole("radio", { name: "Follow-up requested", exact: true }).check();
    await dispDialog.getByLabel("Disposition rationale").fill("Need confirmation of fallback endpoint config.");
    await dispDialog.getByRole("button", { name: "Record disposition", exact: true }).click();
    await expect(notifications(audPage).getByText("Disposition recorded.", { exact: true })).toBeVisible();

    await audPage.getByRole("button", { name: "Open follow-up", exact: true }).click();
    const followUpDialog = audPage.getByRole("dialog", { name: "Open follow-up question" });
    await followUpDialog.getByLabel("Follow-up prompt").fill("Please confirm fallback ingress port 8443 cipher policy.");
    await followUpDialog.getByRole("button", { name: "Open follow-up", exact: true }).click();
    await expect(notifications(audPage).getByText("Follow-up opened.", { exact: true })).toBeVisible();

    expect(forbiddenAuditorRequests).toEqual([]);
    await expectZeroAxeViolations(audPage);
    await expectNoHorizontalOverflow(audPage);

    // 5. Operator responds to the follow-up thread
    await opPage.goto(`/audits/engagements?engagement=${encodeURIComponent(engagementId)}&section=feedback`);
    await expect(opPage.getByRole("heading", { name: engagementTitle, exact: true, level: 1 })).toBeVisible();
    await opPage.getByRole("region", { name: "Feedback ledger" }).getByRole("button", { name: /^Actions for Follow-up question/ }).first().click();
    await opPage.getByRole("menuitem", { name: /^Open thread / }).click();
    await expect(opPage.getByRole("heading", { name: "Follow-up thread", exact: true })).toBeVisible();
    await opPage.getByLabel("Operator response").fill("Fallback port 8443 enforces TLS 1.3 only.");
    await opPage.getByRole("button", { name: "Send response", exact: true }).click();
    await expect(opPage.getByText("Fallback port 8443 enforces TLS 1.3 only.", { exact: true }).first()).toBeVisible();

    // 6. Engagement Auditor resolves the follow-up thread
    await audPage.goto(`/audits/engagements?engagement=${encodeURIComponent(engagementId)}&section=feedback`);
    await audPage.getByRole("region", { name: "Feedback ledger" }).getByRole("button", { name: /^Actions for Follow-up question/ }).first().click();
    await audPage.getByRole("menuitem", { name: /^Open thread / }).click();
    await expect(audPage.getByText("Fallback port 8443 enforces TLS 1.3 only.", { exact: true }).first()).toBeVisible();
    await audPage.getByLabel("Resolution note").fill("Verified TLS 1.3 restriction in config.");
    await audPage.getByRole("button", { name: "Resolve follow-up", exact: true }).click();
    await expect(audPage.getByText("Resolved", { exact: true }).first()).toBeVisible();
    await expect(audPage.getByRole("button", { name: "Resolve follow-up", exact: true })).toHaveCount(0);

    // 7. Operator exports handoff and revokes engagement -> Auditor loses access (`404`)
    await opPage.getByRole("button", { name: "Export handoff", exact: true }).click();
    const exportPanel = opPage.getByRole("dialog", { name: "Export handoff package", exact: true });
    const exportButton = exportPanel.getByRole("button", { name: "Export package", exact: true });
    await expect(exportButton).toBeEnabled();
    const [download] = await Promise.all([
      opPage.waitForEvent("download"),
      exportButton.click(),
    ]);
    expect(download.suggestedFilename()).toBe("open-compliance-audit-handoff.zip");
    // The package stores its files uncompressed, so the engagement ID is readable in its bytes.
    const handoffPackage = await readFile(await download.path());
    expect(handoffPackage.subarray(0, 2).toString("latin1")).toBe("PK");
    expect(handoffPackage.includes(engagementId)).toBe(true);
    await expect(exportPanel.getByRole("list", { name: "Past exports" }).getByRole("listitem")).toHaveCount(1);
    await opPage.keyboard.press("Escape");
    await expect(exportPanel).toHaveCount(0);

    await opPage.getByRole("button", { name: "More engagement actions" }).click();
    await opPage.getByRole("menuitem", { name: "Revoke engagement", exact: true }).click();
    const confirmDialog = opPage.getByRole("alertdialog", { name: `Revoke ${engagementTitle}?`, exact: true });
    await expect(confirmDialog).toBeVisible();
    await confirmDialog.getByRole("button", { name: "Revoke engagement", exact: true }).click();
    await expect(opPage.getByText("Engagement revoked", { exact: true })).toBeVisible();
    await expect(opPage.getByText("Fallback port 8443 enforces TLS 1.3 only.", { exact: true }).first()).toBeVisible();

    await audPage.reload();
    await expect(audPage.getByRole("heading", { name: "Engagement unavailable", exact: true })).toBeVisible();
    expect((await auditorContext.request.get(reportPath(selectedReport.id))).status()).toBe(404);
  } finally {
    await operatorContext.close();
    await testerContext.close();
    await auditorContext.close();
  }
});
