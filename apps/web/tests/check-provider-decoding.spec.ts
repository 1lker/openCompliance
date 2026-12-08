import { expect, test, type Page } from "@playwright/test";
import {
  decodeCheckPage,
  decodeCheckSource,
  type Check,
  type CheckSummary,
  type Overview,
  type WorkspaceAccess,
} from "../src/api";
import type { ReviewResponse } from "../src/auditor-review/types";
import { providerDisplay } from "../src/connectors/providerDisplay";
import { routeChecks } from "./support/checkRoutes";
import { person } from "./support/people";

const operator: WorkspaceAccess = { workspaceId: "northwind", memberId: "priya-shah", role: "operator" };
const reviewer: WorkspaceAccess = { workspaceId: "northwind", memberId: "daniel-okafor", role: "reviewer" };
const daniel = person(reviewer.memberId, "Daniel Okafor");

const currentDigest = `sha256:${"a".repeat(64)}`;
const priorDigest = `sha256:${"b".repeat(64)}`;

const emailDomainCheck: Check = {
  id: "check-email-domain-1",
  title: "Parked domain refuses mail",
  description: "Verify parked domains publish SPF and DMARC records that reject mail.",
  repository: "example.invalid",
  checkedAt: "2026-12-08T09:11:15Z",
  status: "failed",
  rule: "A parked domain publishes v=spf1 -all and a rejecting DMARC policy.",
  source: {
    provider: "email_domain",
    targetName: "example.invalid",
    coverage: "complete",
    coverageReasons: [],
    health: "verified",
  },
  observations: [
    {
      id: "obs-email-1",
      label: "DMARC record",
      detail: "No DMARC TXT record was found at _dmarc.example.invalid.",
      recordedAt: "2026-12-08T09:11:15Z",
      source: "DNS lookup for example.invalid",
    },
  ],
};

const googleCloudCheck: Check = {
  id: "check-google-cloud-1",
  title: "Cloud Storage buckets block public access",
  description: "Verify uniform bucket-level access and public access prevention across projects.",
  repository: "northwind-prod",
  checkedAt: "2026-12-08T09:12:00Z",
  status: "passed",
  rule: "Every Cloud Storage bucket enforces public access prevention.",
  source: {
    provider: "google_cloud",
    targetName: "northwind-prod",
    coverage: "complete",
    coverageReasons: [],
    health: "verified",
  },
  observations: [
    {
      id: "obs-gcp-1",
      label: "Bucket policy",
      detail: "All 4 buckets in northwind-prod enforce public access prevention.",
      recordedAt: "2026-12-08T09:12:00Z",
      source: "Google Cloud Storage API",
    },
  ],
};

const providerChecks: readonly Check[] = [emailDomainCheck, googleCloudCheck];

function summaryOf(check: Check): CheckSummary {
  return {
    id: check.id,
    title: check.title,
    repository: check.repository,
    checkedAt: check.checkedAt,
    status: check.status,
    ...(check.source ? { provider: check.source.provider } : {}),
  };
}

function overviewOf(access: WorkspaceAccess, checks: readonly Check[]): Overview {
  return {
    access,
    total: checks.length,
    passed: checks.filter((check) => check.status === "passed").length,
    failed: checks.filter((check) => check.status === "failed").length,
    insufficientEvidence: checks.filter((check) => check.status === "insufficient_evidence").length,
    repositoryCount: checks.length,
    tenantCount: 0,
    latestCheckedAt: googleCloudCheck.checkedAt,
    recentChecks: checks.map(summaryOf),
  };
}

function reviewOf(access: WorkspaceAccess, evidence: Check, extra: Partial<ReviewResponse> = {}): ReviewResponse {
  return {
    workspaceId: access.workspaceId,
    memberId: access.memberId,
    role: access.role,
    checkId: evidence.id,
    evidenceRevisionDigest: currentDigest,
    disposition: "pending_review",
    currentDisposition: null,
    dispositionHistory: [],
    followUps: [],
    evidence,
    ...extra,
  };
}

async function signIn(page: Page, access: WorkspaceAccess) {
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/session", (route) => route.fulfill({ json: access }));
}

async function routeCheckSupport(page: Page, access: WorkspaceAccess, checks: readonly Check[]) {
  await page.route(/\/api\/remediations(?:\?|$)/, (route) => route.fulfill({
    json: { workspaceId: access.workspaceId, memberId: access.memberId, tasks: [], nextBefore: null },
  }));
  for (const check of checks) {
    await page.route(new RegExp(`/api/checks/${check.id}/exceptions(?:\\?|$)`), (route) => {
      const revision = new URL(route.request().url()).searchParams.get("revision") ?? currentDigest;
      return route.fulfill({
        json: {
          access,
          checkId: check.id,
          evidenceRevisionDigest: revision,
          eligible: revision === currentDigest,
          exception: null,
          earlier: [],
        },
      });
    });
  }
}

test("Home loads and lists email_domain and google_cloud checks", async ({ page }) => {
  const emptyGroup = { total: 0, items: [], nextCursor: null };
  await page.route("**/api/**", (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
  await signIn(page, operator);
  await page.route("**/api/overview", (route) => route.fulfill({ json: overviewOf(operator, providerChecks) }));
  await page.route("**/api/my-work", (route) => route.fulfill({
    json: {
      access: operator,
      asOf: "2026-12-08T09:15:00Z",
      dueSoonDays: 7,
      asked: ["failed_check"],
      groups: {
        overdue: emptyGroup,
        dueSoon: emptyGroup,
        upcoming: emptyGroup,
        waiting: emptyGroup,
        noDate: emptyGroup,
      },
    },
  }));

  await page.goto("/");

  await expect(page.getByRole("heading", { level: 1, name: "Home", exact: true })).toBeVisible();
  await expect(page.getByText("Could not load evidence")).toHaveCount(0);
  const recent = page.getByRole("region", { name: "Recent checks", exact: true });
  await expect(recent.getByRole("link", {
    name: `${emailDomainCheck.title} ${emailDomainCheck.repository}`,
    exact: true,
  })).toHaveAttribute("href", `/evidence?check=${emailDomainCheck.id}`);
  await expect(recent.getByRole("link", {
    name: `${googleCloudCheck.title} ${googleCloudCheck.repository}`,
    exact: true,
  })).toHaveAttribute("href", `/evidence?check=${googleCloudCheck.id}`);
});

test("Evidence list and check detail load email_domain and google_cloud checks", async ({ page }) => {
  await page.route("**/api/**", (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
  await signIn(page, operator);
  await routeChecks(page, (route) => route.fulfill({ json: { access: operator, checks: [...providerChecks] } }));
  await routeCheckSupport(page, operator, providerChecks);
  for (const check of providerChecks) {
    await page.route(`**/api/checks/${check.id}/review`, (route) => route.fulfill({ json: reviewOf(operator, check) }));
  }

  await page.goto("/evidence");

  await expect(page.getByRole("heading", { level: 1, name: "Evidence", exact: true })).toBeVisible();
  await expect(page.getByText("Could not load evidence")).toHaveCount(0);
  const table = page.getByRole("table", { name: "Checks", exact: true });
  const emailRow = table.getByRole("button", {
    name: `${emailDomainCheck.title} ${emailDomainCheck.repository}`,
    exact: true,
  });
  const gcpRow = table.getByRole("button", {
    name: `${googleCloudCheck.title} ${googleCloudCheck.repository}`,
    exact: true,
  });
  await expect(emailRow).toBeVisible();
  await expect(gcpRow).toBeVisible();

  await emailRow.click();
  const emailDetail = page.getByRole("article", { name: emailDomainCheck.title, exact: true });
  await expect(emailDetail).toBeVisible();
  await expect(emailDetail.getByText("Email domain", { exact: true })).toBeVisible();
  await expect(emailDetail.getByText("Repository", { exact: true })).toHaveCount(0);
  await expect(emailDetail).toContainText(emailDomainCheck.rule);
  await expect(emailDetail).toContainText(emailDomainCheck.observations[0]!.detail);

  await gcpRow.click();
  const gcpDetail = page.getByRole("article", { name: googleCloudCheck.title, exact: true });
  await expect(gcpDetail).toBeVisible();
  await expect(gcpDetail.getByText("Google Cloud project", { exact: true })).toBeVisible();
  await expect(gcpDetail.getByText("Repository", { exact: true })).toHaveCount(0);
  await expect(gcpDetail).toContainText(googleCloudCheck.rule);
  await expect(gcpDetail).toContainText(googleCloudCheck.observations[0]!.detail);
});

for (const check of providerChecks) {
  test(`auditor review and prior snapshot decode ${check.source!.provider} check`, async ({ page }) => {
    const priorObservation = `Earlier ${check.source!.provider} observation before remediation.`;
    const prior: Check = {
      ...check,
      checkedAt: "2026-12-07T09:00:00Z",
      observations: [{ ...check.observations[0]!, id: `${check.id}-prior-obs`, detail: priorObservation }],
    };
    const disposition = {
      id: "disp-1",
      revisionNumber: 1,
      disposition: "accepted" as const,
      rationale: "Accepted earlier snapshot.",
      reviewerMemberId: reviewer.memberId,
      reviewer: daniel,
      evidenceRevisionDigest: priorDigest,
      recordedAt: "2026-12-07T10:00:00Z",
    };

    await page.route("**/api/**", (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
    await signIn(page, reviewer);
    await routeChecks(page, (route) => route.fulfill({ json: { access: reviewer, checks: [check] } }));
    await routeCheckSupport(page, reviewer, [check]);
    await page.route(`**/api/checks/${check.id}/review`, (route) => route.fulfill({
      json: reviewOf(reviewer, check, { currentDisposition: disposition, dispositionHistory: [disposition] }),
    }));
    await page.route(`**/api/checks/${check.id}/review/revisions/${encodeURIComponent(priorDigest)}`, (route) => route.fulfill({
      json: { evidenceRevisionDigest: priorDigest, evidence: prior, captureDigest: null },
    }));

    await page.goto(`/evidence?check=${check.id}`);

    const detail = page.getByRole("article", { name: check.title, exact: true });
    await expect(detail).toBeVisible();
    const review = page.getByRole("region", { name: "Independent review", exact: true });
    await expect(review).toBeVisible();
    await review.getByRole("button", { name: "Inspect prior snapshot", exact: true }).click();
    const snapshot = review.getByRole("region", { name: "Historical evidence snapshot", exact: true });
    await expect(snapshot).toBeVisible();
    const expectedNoun = check.source!.provider === "email_domain" ? "Email domain" : "Google Cloud project";
    await expect(snapshot.getByText(expectedNoun, { exact: true })).toBeVisible();
    await expect(snapshot.getByText("Repository", { exact: true })).toHaveCount(0);
    await expect(snapshot).toContainText(priorObservation);
  });
}

test("check summary and source decoders accept every provider in providerDisplay and reject unknown values", () => {
  const providers = Object.keys(providerDisplay);
  expect(providers).toContain("email_domain");
  expect(providers).toContain("google_cloud");

  for (const provider of providers) {
    const page = decodeCheckPage({
      checks: [
        {
          id: `check-${provider}`,
          title: `Check for ${provider}`,
          repository: `target-${provider}`,
          checkedAt: "2026-12-08T09:11:15Z",
          status: "passed",
          provider,
        },
      ],
      nextCursor: null,
    });
    expect(page.checks[0]?.provider).toBe(provider);

    const source = decodeCheckSource({
      provider,
      targetName: `target-${provider}`,
      coverage: "complete",
      coverageReasons: [],
      health: "verified",
    });
    expect(source.provider).toBe(provider);
  }

  for (const invalid of ["unknown_provider", "toString", "__proto__"]) {
    expect(() => decodeCheckPage({
      checks: [
        {
          id: "check-invalid",
          title: "Invalid provider check",
          repository: "target",
          checkedAt: "2026-12-08T09:11:15Z",
          status: "passed",
          provider: invalid,
        },
      ],
      nextCursor: null,
    })).toThrow("Invalid check summary payload");

    expect(() => decodeCheckSource({
      provider: invalid,
      targetName: "target",
      coverage: "complete",
      coverageReasons: [],
      health: "verified",
    })).toThrow("Invalid check source payload");
  }
});
