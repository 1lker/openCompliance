import { type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../../src/api";
import type { components } from "../../src/generated/schema";

type Catalog = components["schemas"]["TestCatalog"];
type Entry = components["schemas"]["TestCatalogEntry"];
type Detail = components["schemas"]["TestRuleDetail"];

export const operator = { workspaceId: "northwind", memberId: "priya-shah", role: "operator" } satisfies WorkspaceAccess;

const changeApproval = {
  version: "github.change-approval@1",
  checks: "Every merged pull request was approved by someone other than its author, on its final changes, before it was merged.",
  passesWhen: "The latest decision of an independent reviewer approves the final pull request head before the merge.",
  failsWhen: "The pull request was merged without an independent approval of its final head, or the reviewer later requested changes.",
  insufficientWhen: "Reviews or dismissals could not be read in full, for example because a permission is missing, GitHub limited requests or the source was unavailable.",
};

const soc2 = { framework: "aicpa-soc2-security", frameworkName: "SOC 2 Security (Common Criteria)", edition: "2017" };
const iso27001 = { framework: "iso-iec-27001", frameworkName: "ISO/IEC 27001", edition: "2022" };
const gdpr = { framework: "eu-gdpr", frameworkName: "GDPR", edition: "2016-679" };

const github: Entry = {
  ruleId: "github.change-approval", title: "Change approval", provider: "github", version: changeApproval.version,
  permissions: ["pull_requests:read", "metadata:read"],
  resourceScope: "Merged pull requests in the repository the GitHub connection is set up for.",
  cadence: { kind: "scheduled", intervalHours: 24 },
  requirements: [
    { ...soc2, identifier: "CC5.2", title: "General technology controls" },
    { ...soc2, identifier: "CC8.1", title: "Authorising and testing changes" },
    { ...iso27001, identifier: "A.8.32", title: "Change management" },
  ],
  howToFix: "Require an approving review from someone other than the author before merging, and ask for a new review after pushing more changes. When evidence is insufficient, give the GitHub App read access to pull requests and run the check again.",
  versions: [changeApproval],
  connectorHealth: "configured",
  state: "run",
  scopes: [{
    targetId: "77", targetName: "northwind/payments-api", result: "failed", ruleVersion: changeApproval.version,
    versionKnown: true, checkId: "github-approval-6a1f", checkedAt: "2026-12-02T09:05:00Z", coverage: "partial",
    coverageReasons: [], runReason: "source_page_limit", lastCompleteRunAt: "2026-12-01T09:04:00Z",
  }],
};

const google: Entry = {
  ruleId: "google-workspace.selected-super-admin-2sv", title: "Super admin 2-Step Verification", provider: "google_workspace",
  version: "google-workspace.selected-super-admin-2sv@1",
  permissions: ["https://www.googleapis.com/auth/admin.directory.user.readonly"],
  resourceScope: "The super admin accounts selected in the connected Google Workspace tenant.",
  cadence: { kind: "on_request" },
  requirements: [
    { ...soc2, identifier: "CC6.1", title: "Logical access protection" },
    { ...iso27001, identifier: "A.5.17", title: "Authentication secrets" },
    { ...iso27001, identifier: "A.8.5", title: "Secure authentication" },
    { ...gdpr, identifier: "ART-32", title: "Security of processing" },
  ],
  howToFix: "Turn on 2-Step Verification for each listed account and enforce it in the Google Admin console. When evidence is insufficient, reconnect Google Workspace with read access to users and run the check again.",
  versions: [{
    version: "google-workspace.selected-super-admin-2sv@1",
    checks: "Every selected super admin account is active, enrolled in 2-Step Verification and has it enforced.",
    passesWhen: "Every selected account is an active super admin with 2-Step Verification enrolled and enforced.",
    failsWhen: "A selected account is suspended, is not a super admin, or does not have 2-Step Verification enrolled and enforced.",
    insufficientWhen: "One or more selected accounts could not be read, for example because consent was withdrawn, a permission is missing or Google was unavailable.",
  }],
  connectorHealth: "not_configured",
  state: "disabled",
  scopes: [],
};

function catalog(access: WorkspaceAccess, entries: Entry[], unknownRuleId: string): Catalog {
  return {
    access,
    entries,
    unknown: access.role === "operator" ? [{
      ruleId: unknownRuleId, provider: "github",
      scopes: [{
        targetId: "77", targetName: "northwind/payments-api", result: "insufficient_evidence",
        ruleVersion: `${unknownRuleId}@3`, versionKnown: false, checkId: "github-retired-2c9d",
        checkedAt: "2026-11-12T08:30:00Z", coverage: "unknown", coverageReasons: ["source_unavailable"], runReason: null,
        lastCompleteRunAt: null,
      }],
    }] : [],
  };
}

function run(pullRequest: number, checkId: string, result: Detail["runs"][number]["result"], checkedAt: string) {
  return {
    checkId, title: "Change approval", pullRequest, ruleVersion: changeApproval.version, versionKnown: true,
    targetName: "northwind/payments-api", result, checkedAt, coverage: "complete" as const, coverageReasons: [],
  };
}

const twoStepControl = { title: "Two-step verification for administrators" };

function detail(access: WorkspaceAccess, entry: Entry): Detail {
  const operating = access.role === "operator";
  const google = entry.provider === "google_workspace";
  return {
    access,
    entry,
    settings: [],
    runs: entry.provider === "github" && entry.state === "run" ? [
      run(184, "github-approval-6a1f", "failed", "2026-12-02T09:00:00Z"),
      run(183, "github-approval-5e02", "passed", "2026-12-02T08:40:00Z"),
      { ...run(181, "github-approval-31c0", "insufficient_evidence", "2026-12-01T09:00:00Z"),
        coverage: "partial", coverageReasons: ["missing_permission"] },
    ] : [],
    controls: operating && entry.state === "run"
      ? [{ controlId: "12", title: "Independent change approval", controlRevision: 2, checkId: "github-approval-31c0" }]
      : [],
    intendedControls: !operating ? []
      : google
        ? []
        : [
          { controlId: "12", title: "Independent change approval", controlRevision: 2, ruleVersion: changeApproval.version },
          { controlId: "15", title: "Independent approval of production changes", controlRevision: 1, ruleVersion: changeApproval.version },
        ],
    starterControls: operating && google ? [{ entryId: "admin-two-step-verification", title: twoStepControl.title }] : [],
    detachedControls: [],
  };
}

/**
 * The catalog and its test records, as the API serves them: GitHub's change approval, Google Workspace's test, and one stored result whose rule this release does not describe.
 * `titles` gives either test a longer title, for a name that wraps.
 */
export async function mockTestCatalog(page: Page, unknownRuleId = "github.retired-branch-protection", titles: { github?: string; google?: string } = {}) {
  const entries = [{ ...github, title: titles.github ?? github.title }, { ...google, title: titles.google ?? google.title }];
  await page.route(/\/api\/test-catalog(?:\?|$)/, (route) => route.fulfill({ json: catalog(operator, entries, unknownRuleId) }));
  await page.route(/\/api\/test-catalog\/custom-rules(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, rules: [], nextAfter: null, total: 0 } }));
  for (const entry of entries) {
    await page.route(`**/api/test-catalog/${entry.ruleId}*`, (route) => route.fulfill({ json: detail(operator, entry) }));
  }
}
