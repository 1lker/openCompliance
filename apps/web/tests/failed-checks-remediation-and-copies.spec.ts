import { expect, test, type Page } from "@playwright/test";
import type { Check, WorkspaceAccess } from "../src/api";
import type { MyWork, WorkGroup } from "../src/my-work/transport";
import { routeChecks } from "./support/checkRoutes";
import { person } from "./support/people";
import { memberPage } from "./support/personPicker";

const operator: WorkspaceAccess = {
  workspaceId: "northwind",
  memberId: "priya-shah",
  role: "operator",
};
const secondOperator = { id: "marco-alvarez", displayName: "Marco Alvarez", active: true };
const priya = { id: "priya-shah", displayName: "Priya Shah", active: true };
const DIGEST = `sha256:${"a".repeat(64)}`;
const REDACTED_DIGEST = `sha256:${"b".repeat(64)}`;
const CHECKED_AT = "2026-12-10T10:00:00Z";
const emptyGroup: WorkGroup = { total: 0, items: [], nextCursor: null };

async function routeBase(page: Page, checks: Check[]) {
  await page.route("**/api/**", (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
  await page.route("**/api/session", (route) => route.fulfill({ json: operator }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/workspace/members*", (route) => route.fulfill({
    json: memberPage(operator, [
      [priya.id, priya.displayName],
      [secondOperator.id, secondOperator.displayName],
    ]),
  }));
  await page.route("**/api/workspace/assignment-members*", (route) => route.fulfill({
    json: memberPage(operator, [
      [priya.id, priya.displayName],
      [secondOperator.id, secondOperator.displayName],
    ]),
  }));
  await routeChecks(page, (route) => route.fulfill({ json: { access: operator, checks } }));
  await page.route("**/api/evidence-retention/record-status*", (route) => route.fulfill({
    json: {
      access: operator,
      evidenceClass: "connector_receipts",
      recordId: checks[0]?.id ?? "",
      retentionDueAt: null,
      blockers: [],
    },
  }));
  await page.route("**/api/checks/*/review*", (route) => {
    const checkId = decodeURIComponent(new URL(route.request().url()).pathname.split("/")[3] ?? "");
    const check = checks.find((item) => item.id === checkId) ?? checks[0]!;
    return route.fulfill({
      json: {
        ...operator,
        checkId: check.id,
        evidenceRevisionDigest: DIGEST,
        evidence: check,
        disposition: "pending_review",
        currentDisposition: null,
        dispositionHistory: [],
        followUps: [],
      },
    });
  });
  await page.route("**/api/checks/*/revisions/*/redactions*", (route) => route.fulfill({
    json: { access: operator, originalDigest: DIGEST, redactions: [], nextBefore: null },
  }));
  await page.route("**/api/checks/*/exceptions*", (route) => route.fulfill({
    json: {
      access: operator,
      checkId: checks[0]?.id ?? "",
      evidenceRevisionDigest: DIGEST,
      eligible: true,
      exception: null,
      earlier: [],
      earlierNextBefore: null,
      latestExpiresAt: "2027-06-10T00:00:00Z",
      maximumMonths: 6,
      coveredBy: null,
      proposalWaitsFor: null,
    },
  }));
}

test("failed GitHub check gets an owner on the shared path, opens in My work side panel, and links to GitHub", async ({ page }) => {
  const githubCheck: Check = {
    id: "gh-102",
    title: "Pull request #102 change approval",
    description: "Pull request #102 was merged at commit aaaaaaa, but approval from octocat was for an earlier commit bbbbbbb.",
    repository: "example/approval-demo",
    checkedAt: CHECKED_AT,
    status: "failed",
    rule: "An independent reviewer approves the final pull request head commit.",
    observations: [
      {
        id: "obs-1",
        label: "Pull request head",
        detail: "Merged commit aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        recordedAt: CHECKED_AT,
        source: "https://github.com/example/approval-demo/pull/102",
      },
    ],
    source: {
      provider: "github",
      ruleId: "github.change-approval",
      targetName: "example/approval-demo",
      coverage: "complete",
      coverageReasons: [],
      health: "verified",
    },
  };

  await routeBase(page, [githubCheck]);

  let currentTask: Record<string, unknown> | null = null;
  const assignRequests: Array<Record<string, unknown>> = [];

  await page.route("**/api/remediations/due-dates*", (route) => route.fulfill({
    json: {
      discoveredOn: "2026-12-10",
      today: "2026-12-12",
      defaults: [
        { severity: "critical", dueOn: "2026-12-19" },
        { severity: "high", dueOn: "2027-01-09" },
        { severity: "medium", dueOn: "2027-03-10" },
        { severity: "low", dueOn: "2027-06-08" },
      ],
    },
  }));

  await page.route("**/api/remediations", async (route) => {
    const req = route.request();
    if (req.method() === "GET") {
      return route.fulfill({
        json: {
          workspaceId: operator.workspaceId,
          memberId: operator.memberId,
          tasks: currentTask ? [currentTask] : [],
          nextBefore: null,
        },
      });
    }
    const body = req.postDataJSON() as Record<string, unknown>;
    assignRequests.push(body);
    const chosenOwner = body.ownerMemberId === secondOperator.id ? secondOperator : priya;
    currentTask = {
      id: "301",
      sourceKind: "connector_check",
      sourceId: githubCheck.id,
      checkId: githubCheck.id,
      title: githubCheck.title,
      provider: "github",
      failedAt: CHECKED_AT,
      owner: chosenOwner,
      unowned: false,
      severity: body.severity ?? "high",
      defaultDueOn: "2027-01-09",
      dueOn: body.dueOn ?? "2027-01-09",
      dueReason: null,
      overdue: false,
      status: "open",
      closedBy: null,
      fixDocument: null,
      fixedAt: null,
      fixedBy: null,
      selfVerified: false,
      fixerMayVerify: false,
      verifiedAt: null,
      verifiedBy: null,
      checkDetail: {
        result: "failed",
        description: githubCheck.description,
        observations: githubCheck.observations.map(({ label, detail, recordedAt }) => ({ label, detail, recordedAt })),
      },
      history: [
        {
          kind: "assigned",
          actor: priya,
          owner: chosenOwner,
          recordedAt: "2026-12-12T09:00:00Z",
          severity: body.severity ?? "high",
          dueOn: body.dueOn ?? "2027-01-09",
          note: null,
          fixDocument: null,
        },
      ],
    };
    return route.fulfill({ status: 201, json: currentTask });
  });

  await page.route("**/api/remediations?*", (route) => route.fulfill({
    json: {
      workspaceId: operator.workspaceId,
      memberId: operator.memberId,
      tasks: currentTask ? [currentTask] : [],
      nextBefore: null,
    },
  }));

  await page.route("**/api/remediations/301", (route) => {
    if (!currentTask) return route.fulfill({ status: 404, json: { error: "not_found" } });
    return route.fulfill({ json: currentTask });
  });

  await page.route("**/api/my-work*", (route) => {
    const queue: MyWork = {
      access: operator,
      asOf: "2026-12-12T09:00:00Z",
      dueSoonDays: 7,
      asked: ["remediation_task"],
      groups: {
        overdue: emptyGroup,
        waiting: emptyGroup,
        dueSoon: emptyGroup,
        upcoming: {
          total: currentTask ? 1 : 0,
          items: currentTask ? [{
            kind: "remediation_task",
            primaryAction: "open_check",
            id: "301",
            parentId: null,
            revision: null,
            checkId: githubCheck.id,
            evidenceRevisionDigest: null,
            title: githubCheck.title,
            detail: "example/approval-demo",
            dueOn: "2027-01-09",
            waitingSince: null,
            count: 1,
            owner: person(priya.id, priya.displayName),
          }] : [],
          nextCursor: null,
        },
        noDate: emptyGroup,
      },
    };
    return route.fulfill({ json: queue });
  });

  await page.route("**/api/github/connection", (route) => route.fulfill({
    json: {
      access: operator,
      configured: false,
      connected: false,
      appCreation: { available: true, callbackUrl: "http://127.0.0.1/callback" },
    },
  }));

  await page.goto("/evidence?check=gh-102");
  const remediation = page.getByRole("region", { name: "Remediation", exact: true });
  await expect(remediation).toBeVisible();
  await expect(remediation.getByRole("button", { name: "Assign owner", exact: true })).toBeVisible();

  await remediation.getByRole("button", { name: "Assign owner", exact: true }).click();
  const drawer = page.getByRole("dialog", { name: "Assign owner", exact: true });
  await drawer.getByRole("combobox", { name: /^Owner/ }).click();
  await page.getByRole("option", { name: /Priya Shah/ }).click();
  await drawer.getByRole("radio", { name: /High/ }).check();
  await drawer.getByRole("button", { name: "Assign owner", exact: true }).click();

  await expect(drawer).toBeHidden();
  expect(assignRequests).toHaveLength(1);
  expect(assignRequests[0]).toMatchObject({
    sourceKind: "connector_check",
    sourceId: "gh-102",
    ownerMemberId: "priya-shah",
    severity: "high",
  });

  // Open task uses inline OwnerField rather than a separate Change owner drawer button.
  await expect(remediation.getByRole("button", { name: "Change owner", exact: true })).toHaveCount(0);
  await expect(remediation.getByRole("combobox", { name: /Owner: Priya Shah/ })).toBeVisible();

  // Navigate to My work and open the remediation task in a non-modal side panel with a connector link.
  await page.goto("/my-work");
  await page.getByRole("link", { name: githubCheck.title }).click();
  const sidePanel = page.getByRole("dialog", { name: githubCheck.title });
  await expect(sidePanel).toBeVisible();
  await expect(sidePanel).not.toHaveAttribute("aria-modal", "true");
  await expect(sidePanel.getByRole("button", { name: "Close", exact: true })).toHaveCount(1);

  const connectorLink = sidePanel.getByRole("link", { name: "Open GitHub", exact: true });
  await expect(connectorLink).toHaveAttribute("href", "/github");
  await connectorLink.click();
  await expect(page).toHaveURL(/\/github$/);
});

test("proposer withdraws a pending check exception and can propose again", async ({ page }) => {
  const failedCheck: Check = {
    id: "chk-exc-1",
    title: "DMARC failure report address",
    description: "Inherited DMARC record from example.com has no failure report (ruf) address.",
    repository: "sub.example.com",
    checkedAt: CHECKED_AT,
    status: "failed",
    rule: "DMARC records should specify a failure report address.",
    observations: [],
    source: {
      provider: "email_domain",
      ruleId: "email-domain-dmarc-failure-address",
      targetName: "sub.example.com",
      coverage: "complete",
      coverageReasons: [],
      health: "verified",
    },
  };

  await routeBase(page, [failedCheck]);

  let currentException: Record<string, unknown> = {
    id: "501",
    checkId: failedCheck.id,
    ownerMemberId: priya.id,
    owner: priya,
    proposedByMemberId: priya.id,
    proposedBy: priya,
    proposedAt: "2026-12-11T10:00:00Z",
    reasonCode: "RESIDUAL_RISK_WITHIN_APPETITE",
    reason: "Wrong expiry entered by mistake.",
    expiresAt: "2027-01-10T00:00:00Z",
    state: "pending",
    decision: null,
    withdrawal: null,
  };
  const withdrawRequests: Array<Record<string, unknown>> = [];

  await page.route("**/api/remediations*", (route) => route.fulfill({
    json: { workspaceId: operator.workspaceId, memberId: operator.memberId, tasks: [], nextBefore: null },
  }));

  await page.route("**/api/checks/chk-exc-1/exceptions/501/withdraw", (route) => {
    withdrawRequests.push(route.request().postDataJSON() as Record<string, unknown>);
    currentException = {
      ...currentException,
      state: "withdrawn",
      withdrawal: {
        withdrawnByMemberId: priya.id,
        withdrawnBy: priya,
        withdrawnAt: "2026-12-12T09:05:00Z",
      },
    };
    return route.fulfill({
      status: 200,
      json: {
        access: operator,
        checkId: failedCheck.id,
        evidenceRevisionDigest: DIGEST,
        eligible: true,
        exception: currentException,
        earlier: [],
        earlierNextBefore: null,
        latestExpiresAt: "2027-06-10T00:00:00Z",
        maximumMonths: 6,
        coveredBy: null,
        proposalWaitsFor: null,
      },
    });
  });

  await page.route("**/api/checks/chk-exc-1/exceptions?*", (route) => route.fulfill({
    json: {
      access: operator,
      checkId: failedCheck.id,
      evidenceRevisionDigest: DIGEST,
      eligible: true,
      exception: currentException,
      earlier: [],
      earlierNextBefore: null,
      latestExpiresAt: "2027-06-10T00:00:00Z",
      maximumMonths: 6,
      coveredBy: null,
      proposalWaitsFor: null,
    },
  }));

  await page.goto("/evidence?check=chk-exc-1");
  const governance = page.getByRole("region", { name: "Exception governance", exact: true });
  await expect(governance).toBeVisible();

  // Three actions (Record exception decision, Choose verified retest, Withdraw proposal):
  // keeps one visible next-step button and places the other two inside MoreMenu (never a 1-item menu
  // and never a visible destructive button alongside other actions).
  await expect(governance.getByRole("button", { name: "Record exception decision", exact: true })).toBeVisible();
  await expect(governance.getByRole("button", { name: "Withdraw proposal", exact: true })).toHaveCount(0);
  await governance.getByRole("button", { name: "More exception actions", exact: true }).click();
  await expect(page.getByRole("menuitem")).toHaveCount(2);
  await expect(page.getByRole("menuitem", { name: "Choose verified retest", exact: true })).toBeVisible();
  await page.getByRole("menuitem", { name: "Withdraw proposal", exact: true }).click();

  const confirm = page.getByRole("alertdialog", { name: "Withdraw exception proposal?" });
  await expect(confirm).toBeVisible();
  await confirm.getByRole("button", { name: "Withdraw proposal", exact: true }).click();
  await expect(confirm).toBeHidden();

  expect(withdrawRequests).toHaveLength(1);
  expect(withdrawRequests[0]).toMatchObject({
    workspaceId: operator.workspaceId,
    memberId: operator.memberId,
    evidenceRevisionDigest: DIGEST,
  });

  await expect(governance.getByText("Withdrawn", { exact: true })).toBeVisible();
  await expect(governance.getByRole("button", { name: "Withdraw proposal", exact: true })).toHaveCount(0);
  await expect(governance.getByRole("button", { name: "Propose exception", exact: true })).toBeVisible();
});

test("withdrawing a renewal proposal restores the earlier approved exception and re-renewal works immediately", async ({ page }) => {
  const failedCheck: Check = {
    id: "chk-exc-ren-1",
    title: "DMARC failure report address",
    description: "Inherited DMARC record from example.com has no failure report (ruf) address.",
    repository: "sub.example.com",
    checkedAt: CHECKED_AT,
    status: "failed",
    rule: "DMARC records should specify a failure report address.",
    observations: [],
    source: {
      provider: "email_domain",
      ruleId: "email-domain-dmarc-failure-address",
      targetName: "sub.example.com",
      coverage: "complete",
      coverageReasons: [],
      health: "verified",
    },
  };

  await routeBase(page, [failedCheck]);
  await page.route("**/api/remediations*", (route) => route.fulfill({
    json: { workspaceId: operator.workspaceId, memberId: operator.memberId, tasks: [], nextBefore: null },
  }));
  await page.route("**/api/checks/chk-exc-ren-1/exceptions/*/covered-runs*", (route) => route.fulfill({
    json: { exceptionId: "501", runs: [], nextBefore: null },
  }));
  await page.route("**/api/controls*", (route) => route.fulfill({
    json: { access: operator, controls: [], nextCursor: null },
  }));
  await page.route("**/api/program/risks*", (route) => route.fulfill({
    json: { access: operator, risks: [], nextBefore: null },
  }));

  const approvedException: Record<string, unknown> = {
    id: "501",
    checkId: failedCheck.id,
    ownerMemberId: priya.id,
    owner: priya,
    proposedByMemberId: priya.id,
    proposedBy: priya,
    proposedAt: "2026-12-01T10:00:00Z",
    reasonCode: "RESIDUAL_RISK_WITHIN_APPETITE",
    reason: "Approved during mail provider cutover.",
    expiresAt: "2027-01-10T00:00:00Z",
    state: "approved",
    decision: {
      decision: "approved",
      reason: "Approved by independent reviewer.",
      decidedByMemberId: secondOperator.id,
      decidedBy: secondOperator,
      decidedAt: "2026-12-02T10:00:00Z",
      decidedAs: "operator",
      singleOperator: false,
    },
    withdrawal: null,
  };
  let renewalPending: Record<string, unknown> = {
    id: "502",
    checkId: failedCheck.id,
    ownerMemberId: priya.id,
    owner: priya,
    proposedByMemberId: priya.id,
    proposedBy: priya,
    proposedAt: "2026-12-11T10:00:00Z",
    reasonCode: "RESIDUAL_RISK_WITHIN_APPETITE",
    reason: "Draft renewal with wrong date.",
    expiresAt: "2027-02-10T00:00:00Z",
    state: "pending",
    renewsExceptionId: "501",
    decision: null,
    withdrawal: null,
  };
  let currentException: Record<string, unknown> = renewalPending;
  let currentEarlier: Array<Record<string, unknown>> = [approvedException];
  const proposePayloads: Array<Record<string, unknown>> = [];

  await page.route("**/api/checks/chk-exc-ren-1/exceptions/502/withdraw", (route) => {
    renewalPending = {
      ...renewalPending,
      state: "withdrawn",
      withdrawal: {
        withdrawnByMemberId: priya.id,
        withdrawnBy: priya,
        withdrawnAt: "2026-12-12T09:05:00Z",
      },
    };
    // Server read after withdrawing a same-revision renewal returns approved #501 as active.
    currentException = approvedException;
    currentEarlier = [];
    return route.fulfill({
      status: 200,
      json: {
        access: operator,
        checkId: failedCheck.id,
        evidenceRevisionDigest: DIGEST,
        eligible: true,
        exception: renewalPending,
        earlier: [],
        earlierNextBefore: null,
        latestExpiresAt: null,
        maximumMonths: null,
        coveredBy: null,
        proposalWaitsFor: null,
      },
    });
  });

  await page.route("**/api/checks/chk-exc-ren-1/exceptions*", (route) => {
    if (route.request().method() === "POST") {
      const body = route.request().postDataJSON() as Record<string, unknown>;
      proposePayloads.push(body);
      const created: Record<string, unknown> = {
        id: "503",
        checkId: failedCheck.id,
        ownerMemberId: body.ownerMemberId,
        owner: priya,
        proposedByMemberId: priya.id,
        proposedBy: priya,
        proposedAt: "2026-12-12T09:06:00Z",
        reasonCode: body.reasonCode,
        reason: body.reason,
        expiresAt: body.expiresAt,
        state: "pending",
        renewsExceptionId: body.renewsExceptionId ?? null,
        decision: null,
        withdrawal: null,
      };
      currentException = created;
      currentEarlier = [renewalPending, approvedException];
      return route.fulfill({
        status: 201,
        json: {
          access: operator,
          checkId: failedCheck.id,
          evidenceRevisionDigest: DIGEST,
          eligible: true,
          exception: created,
          earlier: [],
          earlierNextBefore: null,
          latestExpiresAt: null,
          maximumMonths: null,
          coveredBy: null,
          proposalWaitsFor: null,
        },
      });
    }
    return route.fulfill({
      json: {
        access: operator,
        checkId: failedCheck.id,
        evidenceRevisionDigest: DIGEST,
        eligible: true,
        exception: currentException,
        earlier: currentEarlier,
        earlierNextBefore: null,
        latestExpiresAt: "2027-06-10T00:00:00Z",
        maximumMonths: 6,
        coveredBy: null,
        proposalWaitsFor: null,
      },
    });
  });

  await page.goto("/evidence?check=chk-exc-ren-1");
  const governance = page.getByRole("region", { name: "Exception governance", exact: true });
  await expect(governance.getByRole("button", { name: "Record exception decision", exact: true })).toBeVisible();
  await expect(governance.getByRole("button", { name: "Withdraw proposal", exact: true })).toHaveCount(0);

  await governance.getByRole("button", { name: "More exception actions", exact: true }).click();
  await page.getByRole("menuitem", { name: "Withdraw proposal", exact: true }).click();
  const confirm = page.getByRole("alertdialog", { name: "Withdraw exception proposal?" });
  await confirm.getByRole("button", { name: "Withdraw proposal", exact: true }).click();
  await expect(confirm).toBeHidden();

  // Earlier approved exception #501 stays visible and the renewal action targets #501 immediately.
  await expect(governance.getByText("Approved", { exact: true })).toBeVisible();
  await expect(governance.getByText("Approved during mail provider cutover.")).toBeVisible();
  await governance.getByRole("button", { name: "More exception actions", exact: true }).click();
  await expect(page.getByRole("menuitem")).toHaveCount(2);
  await page.getByRole("menuitem", { name: "Renew exception", exact: true }).click();

  const form = page.getByRole("dialog", { name: "Renew exception", exact: true });
  await form.getByLabel("Exception owner").click();
  await page.getByRole("option", { name: /Priya Shah/ }).click();
  await form.getByRole("radio", { name: /Within risk appetite/ }).check();
  await form.getByLabel("Proposal rationale").fill("Corrected renewal rationale.");
  await form.getByLabel("Expires at (UTC)").fill("2027-02-15T00:00");
  await form.getByRole("button", { name: "Renew exception", exact: true }).click();
  await expect(form).toBeHidden();

  expect(proposePayloads).toHaveLength(1);
  expect(proposePayloads[0]).toMatchObject({
    renewsExceptionId: "501",
    reason: "Corrected renewal rationale.",
  });
});

test("created redacted copy can be viewed in side panel, downloaded, and its fingerprint copied", async ({ page }) => {
  const failedCheck: Check = {
    id: "chk-red-1",
    title: "SPF record published",
    description: "No SPF record is published at sub.example.com.",
    repository: "sub.example.com",
    checkedAt: CHECKED_AT,
    status: "failed",
    rule: "Sending domains must publish one SPF TXT record.",
    observations: [
      {
        id: "obs-spf-1",
        label: "SPF record",
        detail: "internal-host@sub.example.com",
        recordedAt: CHECKED_AT,
        source: "DNS TXT sub.example.com",
      },
    ],
    source: {
      provider: "email_domain",
      ruleId: "email-domain-spf-record-published",
      targetName: "sub.example.com",
      coverage: "complete",
      coverageReasons: [],
      health: "verified",
    },
  };

  await routeBase(page, [failedCheck]);
  await page.route("**/api/remediations*", (route) => route.fulfill({
    json: { workspaceId: operator.workspaceId, memberId: operator.memberId, tasks: [], nextBefore: null },
  }));

  let createdRedaction: Record<string, unknown> | null = null;
  let downloadCalls = 0;

  await page.route("**/api/checks/chk-red-1/revisions/*/redactions*", (route) => {
    const req = route.request();
    if (req.method() === "POST") {
      const body = req.postDataJSON() as { redactedFields: string[]; reason: string };
      createdRedaction = {
        id: "77",
        targetKind: "check_receipt",
        checkId: failedCheck.id,
        evidenceRevisionDigest: DIGEST,
        originalDigest: DIGEST,
        redactedDigest: REDACTED_DIGEST,
        redactedFields: body.redactedFields,
        reason: body.reason,
        createdAt: "2026-12-12T09:10:00Z",
        createdBy: priya,
      };
      return route.fulfill({ status: 201, json: { access: operator, redaction: createdRedaction } });
    }
    return route.fulfill({
      json: {
        access: operator,
        originalDigest: DIGEST,
        redactions: createdRedaction ? [createdRedaction] : [],
        nextBefore: null,
      },
    });
  });

  await page.route("**/api/checks/chk-red-1/revisions/*/redactions/77/download", (route) => {
    downloadCalls += 1;
    return route.fulfill({
      status: 200,
      headers: {
        "content-type": "application/json",
        "content-disposition": 'attachment; filename="check-chk-red-1-redacted-77.json"',
        "x-content-redacted": "true",
        "x-original-digest": DIGEST,
        "x-redacted-digest": REDACTED_DIGEST,
      },
      body: JSON.stringify({
        id: failedCheck.id,
        title: failedCheck.title,
        repository: failedCheck.repository,
        description: failedCheck.description,
        rule: failedCheck.rule,
        status: "failed",
        observations: [
          {
            id: "obs-spf-1",
            label: "SPF record",
            detail: "[REDACTED]",
            recordedAt: CHECKED_AT,
            source: "DNS TXT sub.example.com",
          },
        ],
      }, null, 2),
    });
  });

  await page.goto("/evidence?check=chk-red-1");
  const region = page.getByRole("region", { name: "Redacted copies", exact: true });
  await expect(region).toBeVisible();

  await region.getByRole("button", { name: "Create redacted copy", exact: true }).click();
  const createDrawer = page.getByRole("dialog", { name: "Create redacted copy", exact: true });
  await createDrawer.getByLabel("Reason").fill("Mask internal observation details for external share");
  await createDrawer.getByRole("button", { name: "Create redacted copy", exact: true }).click();
  await expect(createDrawer).toBeHidden();

  await expect(region.getByRole("button", { name: /Copy redacted copy fingerprint/ })).toBeVisible();
  await expect(region.getByRole("button", { name: /View redacted copy 77/ })).toBeVisible();
  await expect(region.getByRole("button", { name: "Download redacted copy 77" })).toHaveCount(0);
  await region.getByRole("button", { name: "Actions for redacted copy 77", exact: true }).click();
  await expect(page.getByRole("menuitem", { name: "View redacted copy", exact: true })).toBeVisible();
  await expect(page.getByRole("menuitem", { name: "Download", exact: true })).toBeVisible();
  await page.keyboard.press("Escape");

  // View redacted copy in non-modal side panel by clicking the row.
  await region.getByRole("button", { name: /View redacted copy 77/ }).click();
  const viewPanel = page.getByRole("dialog", { name: "Redacted copy", exact: true });
  await expect(viewPanel).toBeVisible();
  await expect(viewPanel).not.toHaveAttribute("aria-modal", "true");
  await expect(viewPanel.getByText("[REDACTED]", { exact: true })).toBeVisible();

  // Download redacted copy from the panel.
  const [download] = await Promise.all([
    page.waitForEvent("download"),
    viewPanel.getByRole("button", { name: "Download", exact: true }).click(),
  ]);
  expect(download.suggestedFilename()).toBe("check-chk-red-1-redacted-77.json");
  expect(downloadCalls).toBeGreaterThanOrEqual(2);
});

test("migrated GitHub task changes owner inline without severity, VerifiedRetestPicker lists connector_check tasks, and reviewers keep read-only remediation visibility", async ({ page }) => {
  const githubCheck: Check = {
    id: "chk-gh-migrated-1",
    title: "Change approval",
    description: "Pull request #201 merged without independent review on final head aaaaaaa.",
    repository: "acme/legacy",
    checkedAt: CHECKED_AT,
    status: "failed",
    rule: "The latest effective decision by an independent reviewer must approve the final pull request head before merge.",
    observations: [
      {
        id: "obs-gh-mig-1",
        label: "Pull request",
        detail: "acme/legacy#201 merged without independent approval.",
        recordedAt: CHECKED_AT,
        source: "GitHub pull request #201",
      },
    ],
    source: {
      provider: "github",
      ruleId: "github.change-approval",
      targetName: "acme/legacy",
      coverage: "complete",
      coverageReasons: [],
      health: "verified",
    },
  };

  let migratedTask: Record<string, unknown> = {
    id: "510",
    sourceKind: "connector_check",
    sourceId: githubCheck.id,
    checkId: githubCheck.id,
    title: githubCheck.title,
    targetName: "acme/legacy",
    provider: "github",
    connectorDisconnected: false,
    connectorDisconnectedAt: null,
    failedAt: CHECKED_AT,
    owner: priya,
    unowned: false,
    severity: null,
    defaultDueOn: null,
    dueOn: null,
    dueReason: null,
    overdue: false,
    status: "open",
    closedBy: null,
    proofCheckId: null,
    proofCheckedAt: null,
    fixDocument: null,
    fixedAt: null,
    fixedBy: null,
    selfVerified: false,
    fixerMayVerify: false,
    closureNote: null,
    vendor: null,
    verifiedAt: null,
    verifiedBy: null,
    history: [
      { kind: "assigned", actor: priya, owner: priya, recordedAt: CHECKED_AT },
    ],
  };

  const assignPayloads: Record<string, unknown>[] = [];
  await routeBase(page, [githubCheck]);
  await page.route("**/api/remediations*", (route) => {
    const req = route.request();
    if (req.method() === "POST") {
      const body = req.postDataJSON() as Record<string, unknown>;
      assignPayloads.push(body);
      migratedTask = {
        ...migratedTask,
        owner: secondOperator,
        history: [
          ...(migratedTask.history as Record<string, unknown>[]),
          { kind: "assigned", actor: priya, owner: secondOperator, recordedAt: "2026-12-12T09:15:00Z" },
        ],
      };
      return route.fulfill({ json: migratedTask });
    }
    return route.fulfill({
      json: {
        workspaceId: operator.workspaceId,
        memberId: operator.memberId,
        tasks: [migratedTask],
        nextBefore: null,
      },
    });
  });

  await page.goto("/evidence?check=chk-gh-migrated-1");
  const remediation = page.getByRole("region", { name: "Remediation", exact: true });
  await expect(remediation).toBeVisible();
  await remediation.getByRole("combobox", { name: "Owner: Priya Shah" }).click();
  await page.getByRole("option", { name: /Marco Alvarez/ }).click();
  await expect(remediation.getByRole("combobox", { name: "Owner: Marco Alvarez" })).toBeVisible();
  expect(assignPayloads).toHaveLength(1);
  expect(assignPayloads[0]).toMatchObject({
    sourceKind: "connector_check",
    sourceId: "chk-gh-migrated-1",
    ownerMemberId: "marco-alvarez",
  });
  expect(assignPayloads[0]?.severity).toBeUndefined();

  // VerifiedRetestPicker lists a verified connector_check remediation task from /api/remediations?checkId=
  // and links it via POST .../retest without requiring /api/remediations/github.
  const verifiedConnectorTask: Record<string, unknown> = {
    ...migratedTask,
    id: "511",
    status: "verified",
    closedBy: "run",
    proofCheckId: "chk-gh-passed-201",
    proofCheckedAt: "2026-12-12T10:00:00Z",
    verifiedAt: "2026-12-12T10:00:00Z",
    verifiedBy: null,
  };
  let linkedRetest: Record<string, unknown> | undefined;
  let retestLinks = 0;
  const approvedException = {
    id: "612",
    ownerMemberId: priya.id,
    owner: priya,
    proposedByMemberId: priya.id,
    proposedBy: priya,
    proposedAt: "2026-12-11T10:00:00Z",
    reasonCode: "RESIDUAL_RISK_WITHIN_APPETITE",
    reason: "Approved while remediating.",
    expiresAt: "2027-01-11T10:00:00Z",
    state: "approved",
    decision: {
      decision: "approved",
      reason: "Independent approval recorded.",
      decidedByMemberId: secondOperator.id,
      decidedBy: secondOperator,
      decidedAt: "2026-12-11T12:00:00Z",
      decidedAs: "operator",
      singleOperator: false,
    },
  };
  await page.route("**/api/remediations?*", (route) => route.fulfill({
    json: {
      workspaceId: operator.workspaceId,
      memberId: operator.memberId,
      tasks: [verifiedConnectorTask],
      nextBefore: null,
    },
  }));
  await page.route("**/api/checks/chk-gh-migrated-1/exceptions/612/retest", (route) => {
    retestLinks += 1;
    linkedRetest = {
      remediationId: "511",
      proofCheckId: "chk-gh-passed-201",
      proofEvidenceRevisionDigest: REDACTED_DIGEST,
      observedAt: "2026-12-12T10:00:00Z",
      verifiedAt: "2026-12-12T10:00:00Z",
      linkedAt: "2026-12-12T10:05:00Z",
      linkedByMemberId: priya.id,
      linkedBy: priya,
    };
    return route.fulfill({
      status: 201,
      json: {
        access: operator,
        checkId: githubCheck.id,
        evidenceRevisionDigest: DIGEST,
        eligible: true,
        exception: { ...approvedException, verifiedRetest: linkedRetest },
        earlier: [],
        earlierNextBefore: null,
        coveredBy: null,
      },
    });
  });
  await page.route(/\/api\/checks\/chk-gh-migrated-1\/exceptions(?:\?|$)/, (route) => route.fulfill({
    json: {
      access: operator,
      checkId: githubCheck.id,
      evidenceRevisionDigest: DIGEST,
      eligible: true,
      exception: linkedRetest ? { ...approvedException, verifiedRetest: linkedRetest } : approvedException,
      earlier: [],
      earlierNextBefore: null,
      coveredBy: null,
    },
  }));

  await page.reload();
  const governance = page.getByRole("region", { name: "Exception governance", exact: true });
  await governance.getByRole("button", { name: "More exception actions", exact: true }).click();
  await page.getByRole("menuitem", { name: "Choose verified retest", exact: true }).click();
  const picker = page.getByRole("dialog", { name: "Choose verified retest", exact: true });
  await expect(picker).toContainText("chk-gh-passed-201");
  await expect(picker).toContainText("Passing run");
  await picker.getByRole("button", { name: "Link verified retest", exact: true }).click();
  await expect(picker).toBeHidden();
  expect(retestLinks).toBe(1);
  await expect(governance.getByRole("region", { name: "Verified retest", exact: true })).toBeVisible();

  // Reviewer on a failed GitHub check with check.source keeps read-only Remediation visibility
  // and makes zero operator-only /api/remediations requests.
  const reviewerAccess: WorkspaceAccess = {
    workspaceId: operator.workspaceId,
    memberId: "auditor-1",
    role: "reviewer",
  };
  let reviewerRemediationCalls = 0;
  await page.unrouteAll({ behavior: "ignoreErrors" });
  await page.route("**/api/session", (route) => route.fulfill({ json: reviewerAccess }));
  await routeChecks(page, (route) => route.fulfill({ json: { access: reviewerAccess, checks: [githubCheck] } }));
  await page.route("**/api/checks/*/review", (route) => route.fulfill({
    json: {
      ...reviewerAccess,
      checkId: githubCheck.id,
      evidenceRevisionDigest: DIGEST,
      evidence: githubCheck,
      disposition: "pending_review",
      currentDisposition: null,
      dispositionHistory: [],
      followUps: [],
    },
  }));
  await page.route("**/api/checks/*/exceptions*", (route) => route.fulfill({
    json: {
      access: reviewerAccess,
      checkId: githubCheck.id,
      evidenceRevisionDigest: DIGEST,
      eligible: false,
      exception: null,
      earlier: [],
      earlierNextBefore: null,
      coveredBy: null,
    },
  }));
  await page.route("**/api/remediations*", (route) => {
    reviewerRemediationCalls += 1;
    return route.fulfill({ status: 403, json: { error: "forbidden" } });
  });

  await page.goto("/evidence?check=chk-gh-migrated-1");
  const reviewerRemediation = page.getByRole("region", { name: "Remediation", exact: true });
  await expect(reviewerRemediation).toBeVisible();
  await expect(reviewerRemediation.getByText("Read-only", { exact: true })).toBeVisible();
  await expect(reviewerRemediation.getByText("Managed by workspace operators.", { exact: true })).toBeVisible();
  await expect(reviewerRemediation.getByRole("button")).toHaveCount(0);
  await expect(reviewerRemediation.getByRole("form")).toHaveCount(0);
  expect(reviewerRemediationCalls).toBe(0);
});

test("Home Fixes in progress requests status=open, links nonconformity and control_review records, and RemediationTaskDrawer shows accurate nonconformity closure", async ({ page }) => {
  const remediationQueries: string[] = [];
  const ncTask = {
    id: "701",
    sourceKind: "nonconformity",
    sourceId: "44",
    checkId: null,
    title: "Automate quarterly access review reminders",
    targetName: null,
    provider: null,
    failedAt: CHECKED_AT,
    owner: priya,
    unowned: false,
    severity: "high",
    defaultDueOn: "2026-12-24",
    dueOn: "2026-12-24",
    dueReason: null,
    overdue: false,
    status: "open",
    closedBy: null,
    proofCheckId: null,
    proofCheckedAt: null,
    fixDocument: null,
    fixedAt: null,
    fixedBy: null,
    selfVerified: false,
    fixerMayVerify: false,
    closureNote: null,
    vendor: null,
    verifiedAt: null,
    verifiedBy: null,
    checkDetail: null,
    history: [{ kind: "assigned", actor: priya, owner: priya, recordedAt: CHECKED_AT }],
  };
  const crTask = {
    ...ncTask,
    id: "702",
    sourceKind: "control_review",
    sourceId: "88",
    title: "Quarterly access review",
    controlReview: { controlId: "15", controlRevision: 2, reviewId: "88" },
  };
  const myWork: MyWork = {
    access: operator,
    asOf: CHECKED_AT,
    dueSoonDays: 7,
    asked: ["remediation_task"],
    groups: {
      overdue: emptyGroup,
      dueSoon: {
        total: 1,
        nextCursor: null,
        items: [{
          kind: "remediation_task",
          primaryAction: "verify_fix",
          id: "701",
          parentId: "44",
          revision: null,
          checkId: null,
          evidenceRevisionDigest: null,
          title: ncTask.title,
          detail: "Nonconformity",
          dueOn: "2026-12-24",
          waitingSince: null,
          count: 1,
          owner: priya,
          ownerActive: true,
        }],
      },
      upcoming: emptyGroup,
      waiting: emptyGroup,
      noDate: emptyGroup,
    },
  };

  await routeBase(page, []);
  await page.route("**/api/overview", (route) => route.fulfill({
    json: {
      access: operator,
      total: 1,
      passed: 1,
      failed: 0,
      insufficientEvidence: 0,
      repositoryCount: 1,
      tenantCount: 0,
      latestCheckedAt: CHECKED_AT,
      recentChecks: [],
    },
  }));
  await page.route("**/api/my-work*", (route) => route.fulfill({ json: myWork }));
  await page.route("**/api/workspace/activity*", (route) => route.fulfill({
    json: { access: operator, events: [], nextBefore: null },
  }));
  await page.route("**/api/remediations/701", (route) => route.fulfill({ json: ncTask }));
  await page.route(/\/api\/remediations(?:\?|$)/, (route) => {
    remediationQueries.push(new URL(route.request().url()).search);
    return route.fulfill({
      json: {
        workspaceId: operator.workspaceId,
        memberId: operator.memberId,
        tasks: [ncTask, crTask],
        nextBefore: null,
      },
    });
  });

  await page.goto("/");
  const fixes = page.getByRole("region", { name: "Fixes in progress", exact: true });
  await expect(fixes).toBeVisible();
  expect(remediationQueries).toContain("?status=open");
  await expect(fixes.getByRole("button", { name: /Open task|Open nonconformity|Open control/ })).toHaveCount(0);
  await expect(fixes.getByRole("link", { name: new RegExp(`${ncTask.title}.*Open nonconformity`) }))
    .toHaveAttribute("href", "/audits/internal?nonconformity=44");
  await expect(fixes.getByRole("link", { name: new RegExp(`${crTask.title}.*Open control`) }))
    .toHaveAttribute("href", "/controls?control=15&revision=2");

  // Opening the nonconformity task in RemediationTaskDrawer from My work shows the effectiveness-review
  // closure hint (never the false check-run hint) and an Open nonconformity footer link.
  await page.goto("/my-work?peek=remediation_task%3A701");
  const drawer = page.getByRole("dialog", { name: ncTask.title, exact: true });
  await expect(drawer).toBeVisible();
  await expect(drawer).toContainText("Closes when an independent effectiveness review confirms the corrective action.");
  await expect(drawer).not.toContainText("Closes when a later run of the check passes.");
  await expect(drawer.getByRole("link", { name: "Open nonconformity", exact: true }))
    .toHaveAttribute("href", "/audits/internal?nonconformity=44");
});

test("CheckPeek opens Assign owner in place for eligible unowned checks and hides it when already assigned or ineligible", async ({ page }) => {
  const failedCheck: Check = {
    id: "chk-peek-1",
    title: "DMARC aggregate reports",
    description: "Inherited DMARC record from example.com has no aggregate report (rua) mailto address.",
    repository: "sub.example.com",
    checkedAt: CHECKED_AT,
    status: "failed",
    rule: "DMARC records must specify a valid aggregate report address.",
    observations: [],
    source: {
      provider: "email_domain",
      ruleId: "email-domain-dmarc-aggregate-address",
      targetName: "sub.example.com",
      coverage: "complete",
      coverageReasons: [],
      health: "verified",
    },
  };
  const myWork: MyWork = {
    access: operator,
    asOf: CHECKED_AT,
    dueSoonDays: 7,
    asked: ["failed_check"],
    groups: {
      overdue: emptyGroup,
      dueSoon: emptyGroup,
      upcoming: emptyGroup,
      waiting: emptyGroup,
      noDate: {
        total: 1,
        nextCursor: null,
        items: [{
          kind: "failed_check",
          primaryAction: "open_check",
          id: failedCheck.id,
          parentId: null,
          revision: null,
          checkId: failedCheck.id,
          evidenceRevisionDigest: null,
          title: failedCheck.title,
          detail: failedCheck.repository,
          dueOn: null,
          waitingSince: null,
          count: 1,
          owner: null,
          ownerActive: null,
        }],
      },
    },
  };

  let currentCheck: Check = failedCheck;
  let existingTasks: Record<string, unknown>[] = [];
  const postPayloads: Record<string, unknown>[] = [];
  await routeBase(page, [failedCheck]);
  await page.route("**/api/checks/chk-peek-1", (route) => route.fulfill({
    json: { access: operator, check: currentCheck },
  }));
  await page.route("**/api/my-work*", (route) => route.fulfill({ json: myWork }));
  await page.route("**/api/remediations/due-dates*", (route) => route.fulfill({
    json: {
      discoveredOn: "2026-12-10",
      today: "2026-12-12",
      defaults: [
        { severity: "critical", dueOn: "2026-12-17" },
        { severity: "high", dueOn: "2026-12-24" },
        { severity: "medium", dueOn: "2027-01-09" },
        { severity: "low", dueOn: "2027-03-10" },
      ],
    },
  }));
  await page.route(/\/api\/remediations(?:\?|$)/, (route) => {
    const req = route.request();
    if (req.method() === "POST") {
      const body = req.postDataJSON() as Record<string, unknown>;
      postPayloads.push(body);
      const saved = {
        id: "801",
        sourceKind: "connector_check",
        sourceId: failedCheck.id,
        checkId: failedCheck.id,
        title: failedCheck.title,
        targetName: failedCheck.repository,
        provider: "email_domain",
        failedAt: CHECKED_AT,
        owner: priya,
        unowned: false,
        severity: body.severity ?? "high",
        defaultDueOn: "2026-12-24",
        dueOn: body.dueOn ?? "2026-12-24",
        dueReason: null,
        overdue: false,
        status: "open",
        closedBy: null,
        proofCheckId: null,
        proofCheckedAt: null,
        fixDocument: null,
        fixedAt: null,
        fixedBy: null,
        selfVerified: false,
        fixerMayVerify: false,
        closureNote: null,
        vendor: null,
        verifiedAt: null,
        verifiedBy: null,
        history: [{ kind: "assigned", actor: priya, owner: priya, recordedAt: CHECKED_AT }],
      };
      existingTasks = [saved];
      return route.fulfill({ json: saved });
    }
    return route.fulfill({
      json: {
        workspaceId: operator.workspaceId,
        memberId: operator.memberId,
        tasks: existingTasks,
        nextBefore: null,
      },
    });
  });

  // 1. Eligible unowned failed check: ONE link to openHref + Assign owner button opening AssignTaskDrawer in place.
  await page.goto("/my-work?peek=failed_check%3Achk-peek-1");
  const peek = page.getByRole("dialog", { name: failedCheck.title, exact: true });
  await expect(peek).toBeVisible();
  await expect(peek.getByRole("link", { name: "Open full record", exact: true })).toHaveCount(1);
  const assignBtn = peek.getByRole("button", { name: "Assign owner", exact: true });
  await expect(assignBtn).toBeVisible();
  await assignBtn.click();

  const assignDrawer = page.getByRole("dialog", { name: "Assign owner", exact: true });
  await expect(assignDrawer).toBeVisible();
  await assignDrawer.getByRole("combobox", { name: /^Owner/ }).click();
  await page.getByRole("option", { name: /Priya Shah/ }).click();
  await assignDrawer.getByRole("radio", { name: /High/ }).check();
  await assignDrawer.getByRole("button", { name: "Assign owner", exact: true }).click();
  await expect(assignDrawer).toBeHidden();
  expect(postPayloads).toHaveLength(1);
  expect(postPayloads[0]).toMatchObject({
    sourceKind: "connector_check",
    sourceId: "chk-peek-1",
    ownerMemberId: "priya-shah",
    severity: "high",
  });

  // 2. Once a task is already open, CheckPeek shows only Open full record (no Assign owner).
  await page.goto("/my-work?peek=failed_check%3Achk-peek-1");
  await expect(peek).toBeVisible();
  await expect(peek.getByRole("link", { name: "Open full record", exact: true })).toHaveCount(1);
  await expect(peek.getByRole("button", { name: "Assign owner", exact: true })).toHaveCount(0);

  // 3. A failed check without a connector source never shows Assign owner even when no task exists.
  const { source: _omitted, ...unsourcedCheck } = failedCheck;
  currentCheck = unsourcedCheck;
  existingTasks = [];
  await page.goto("/my-work?peek=failed_check%3Achk-peek-1");
  await expect(peek).toBeVisible();
  await expect(peek.getByRole("link", { name: "Open full record", exact: true })).toHaveCount(1);
  await expect(peek.getByRole("button", { name: "Assign owner", exact: true })).toHaveCount(0);
});

test("PR-scoped github.change-approval tasks (newly opened and migrated) reach fix verification and decision closure from the UI", async ({ page }) => {
  const newCheck: Check = {
    id: "chk-gh-pr-301",
    title: "Pull request #301 change approval",
    description: "Pull request #301 was merged without an independent approving review.",
    repository: "acme/service",
    checkedAt: CHECKED_AT,
    status: "failed",
    rule: "An independent reviewer approves the final pull request head commit.",
    observations: [
      {
        id: "obs-pr-301",
        label: "Pull request head",
        detail: "Merged commit aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        recordedAt: CHECKED_AT,
        source: "https://github.com/acme/service/pull/301",
      },
    ],
    source: {
      provider: "github",
      ruleId: "github.change-approval",
      targetName: "acme/service",
      coverage: "complete",
      coverageReasons: [],
      health: "verified",
    },
  };
  const migratedCheck: Check = {
    ...newCheck,
    id: "chk-gh-pr-401",
    title: "Pull request #401 change approval",
    description: "Pull request #401 was merged without an independent approving review.",
  };

  let signedIn: WorkspaceAccess = operator;
  let newTask: Record<string, unknown> = {
    id: "9301",
    sourceKind: "connector_check",
    sourceId: newCheck.id,
    checkId: newCheck.id,
    title: newCheck.title,
    targetName: newCheck.repository,
    provider: "github",
    ruleId: "github.change-approval",
    connectorDisconnected: false,
    connectorDisconnectedAt: null,
    failedAt: CHECKED_AT,
    owner: priya,
    unowned: false,
    severity: "high",
    defaultDueOn: "2027-01-10",
    dueOn: "2027-01-10",
    dueReason: null,
    overdue: false,
    status: "open",
    closedBy: null,
    proofCheckId: null,
    proofCheckedAt: null,
    fixDocument: null,
    fixedAt: null,
    fixedBy: null,
    selfVerified: false,
    fixerMayVerify: false,
    closureNote: null,
    vendor: null,
    verifiedAt: null,
    verifiedBy: null,
    checkDetail: { result: "failed", description: newCheck.description, observations: [] },
    history: [{ kind: "assigned", actor: priya, owner: priya, recordedAt: CHECKED_AT }],
  };
  let migratedTask: Record<string, unknown> = {
    id: "9401",
    sourceKind: "connector_check",
    sourceId: migratedCheck.id,
    checkId: migratedCheck.id,
    title: migratedCheck.title,
    targetName: migratedCheck.repository,
    provider: "github",
    ruleId: "github.change-approval",
    connectorDisconnected: false,
    connectorDisconnectedAt: null,
    failedAt: CHECKED_AT,
    owner: secondOperator,
    unowned: false,
    severity: null,
    defaultDueOn: null,
    dueOn: null,
    dueReason: null,
    overdue: false,
    status: "open",
    closedBy: null,
    proofCheckId: null,
    proofCheckedAt: null,
    fixDocument: null,
    fixedAt: null,
    fixedBy: null,
    selfVerified: false,
    fixerMayVerify: false,
    closureNote: null,
    vendor: null,
    verifiedAt: null,
    verifiedBy: null,
    checkDetail: { result: "failed", description: migratedCheck.description, observations: [] },
    history: [{ kind: "assigned", actor: priya, owner: secondOperator, recordedAt: CHECKED_AT }],
  };

  let uploadedDocs = 0;
  let recordedFixes = 0;
  let verifiedFixes = 0;
  const closedNotes: string[] = [];

  await routeBase(page, [newCheck, migratedCheck]);
  await page.route("**/api/session", (route) => route.fulfill({ json: signedIn }));
  await routeChecks(page, (route) => route.fulfill({ json: { access: signedIn, checks: [newCheck, migratedCheck] } }));
  await page.route("**/api/evidence-retention/record-status*", (route) => route.fulfill({
    json: {
      access: signedIn,
      evidenceClass: "connector_receipts",
      recordId: newCheck.id,
      retentionDueAt: null,
      blockers: [],
    },
  }));
  await page.route("**/api/checks/*/exceptions*", (route) => route.fulfill({
    json: {
      access: signedIn,
      checkId: newCheck.id,
      evidenceRevisionDigest: DIGEST,
      eligible: true,
      exception: null,
      earlier: [],
      earlierNextBefore: null,
      latestExpiresAt: "2027-06-10T00:00:00Z",
      maximumMonths: 6,
      coveredBy: null,
      proposalWaitsFor: null,
    },
  }));
  await page.route("**/api/checks/*/review*", (route) => {
    const checkId = decodeURIComponent(new URL(route.request().url()).pathname.split("/")[3] ?? "");
    const check = checkId === migratedCheck.id ? migratedCheck : newCheck;
    return route.fulfill({
      json: {
        ...signedIn,
        checkId: check.id,
        evidenceRevisionDigest: DIGEST,
        evidence: check,
        disposition: "pending_review",
        currentDisposition: null,
        dispositionHistory: [],
        followUps: [],
      },
    });
  });
  await page.route("**/api/remediations/9301/documents*", (route) => {
    uploadedDocs += 1;
    return route.fulfill({
      status: 201,
      json: {
        document: { id: "701", title: "Post-merge sign-off" },
        version: { version: 1 },
      },
    });
  });
  await page.route("**/api/remediations/9301/fix", (route) => {
    recordedFixes += 1;
    newTask = {
      ...newTask,
      status: "fixed",
      fixDocument: { id: "701", version: 1, title: "Post-merge sign-off" },
      fixedAt: "2026-12-11T10:00:00Z",
      fixedBy: priya,
      history: [
        ...(newTask.history as unknown[]),
        {
          kind: "fixed",
          actor: priya,
          owner: null,
          recordedAt: "2026-12-11T10:00:00Z",
          fixDocument: { id: "701", version: 1, title: "Post-merge sign-off" },
        },
      ],
    };
    return route.fulfill({ json: newTask });
  });
  await page.route("**/api/remediations/9301/verify", (route) => {
    verifiedFixes += 1;
    newTask = {
      ...newTask,
      status: "verified",
      closedBy: "evidence",
      verifiedAt: "2026-12-11T11:00:00Z",
      verifiedBy: secondOperator,
      history: [
        ...(newTask.history as unknown[]),
        {
          kind: "verified",
          actor: secondOperator,
          owner: null,
          recordedAt: "2026-12-11T11:00:00Z",
          fixDocument: { id: "701", version: 1, title: "Post-merge sign-off" },
        },
      ],
    };
    return route.fulfill({ json: newTask });
  });
  await page.route("**/api/remediations/9401/close", (route) => {
    const body = route.request().postDataJSON() as { note: string };
    closedNotes.push(body.note);
    migratedTask = {
      ...migratedTask,
      status: "verified",
      closedBy: "decision",
      closureNote: body.note,
      verifiedAt: "2026-12-11T12:00:00Z",
      verifiedBy: priya,
      history: [
        ...(migratedTask.history as unknown[]),
        {
          kind: "verified",
          actor: priya,
          owner: null,
          recordedAt: "2026-12-11T12:00:00Z",
          note: body.note,
        },
      ],
    };
    return route.fulfill({ json: migratedTask });
  });
  await page.route(/\/api\/remediations\/(9301|9401)$/, (route) => {
    const id = route.request().url().split("/").pop();
    return route.fulfill({ json: id === "9401" ? migratedTask : newTask });
  });
  await page.route(/\/api\/remediations(?:\?|$)/, (route) => {
    const url = new URL(route.request().url());
    const checkId = url.searchParams.get("checkId");
    const tasks = checkId === migratedCheck.id ? [migratedTask] : [newTask];
    return route.fulfill({
      json: { workspaceId: signedIn.workspaceId, memberId: signedIn.memberId, tasks, nextBefore: null },
    });
  });

  // 1. Newly opened PR-scoped task: assignee records a fix document from CheckDetail via RemediationTaskDrawer,
  //    then another operator verifies it independently.
  await page.goto("/evidence?check=chk-gh-pr-301");
  const remediation = page.getByRole("region", { name: "Remediation", exact: true });
  await expect(remediation).toContainText("Closes with a verified fix document, a recorded decision with a note, or a later passing capture of this pull request.");
  await remediation.getByRole("button", { name: "More remediation actions", exact: true }).click();
  await expect(page.getByRole("menuitem", { name: "Close by decision", exact: true })).toBeVisible();
  await page.getByRole("menuitem", { name: "Record fix", exact: true }).click();

  const fixDrawer = page.getByRole("dialog", { name: newCheck.title, exact: true });
  await expect(fixDrawer).toBeVisible();
  await fixDrawer.locator('input[type="file"]').setInputFiles({
    name: "post-merge-signoff.txt",
    mimeType: "text/plain",
    buffer: Buffer.from("Reviewed post-merge by Marco."),
  });
  await fixDrawer.getByLabel("Document title").fill("Post-merge sign-off");
  await fixDrawer.getByRole("button", { name: "Record fix", exact: true }).click();
  await expect(fixDrawer).toBeHidden();
  expect(uploadedDocs).toBe(1);
  expect(recordedFixes).toBe(1);
  await expect(remediation.getByText("Awaiting verification", { exact: true })).toBeVisible();
  // Separation of duties: the assignee cannot self-verify when another operator exists.
  await expect(remediation.getByRole("button", { name: "Verify fix", exact: true })).toHaveCount(0);

  // Switch to the second operator and independently verify the recorded fix.
  signedIn = { workspaceId: operator.workspaceId, memberId: secondOperator.id, role: "operator" };
  await page.reload();
  const verifyBtn = remediation.getByRole("button", { name: "Verify fix", exact: true });
  await expect(verifyBtn).toBeVisible();
  await verifyBtn.click();
  expect(verifiedFixes).toBe(1);
  await expect(remediation.getByText("Verified", { exact: true })).toBeVisible();
  await expect(remediation).toContainText("Post-merge sign-off");

  // 2. Migrated legacy task (severity: null, dueOn: null): non-assignee program manager closes by
  //    decision with a note directly from CheckDetail.
  signedIn = operator;
  await page.goto("/evidence?check=chk-gh-pr-401");
  await expect(remediation.getByRole("button", { name: "Close by decision", exact: true })).toBeVisible();
  await remediation.getByRole("button", { name: "Close by decision", exact: true }).click();
  const decisionDialog = page.getByRole("dialog", { name: "Close by decision", exact: true });
  await decisionDialog.getByLabel("Closure note").fill("Post-merge sign-off recorded in incident review #401.");
  await decisionDialog.getByRole("button", { name: "Close task", exact: true }).click();
  await expect(decisionDialog).toBeHidden();
  expect(closedNotes).toEqual(["Post-merge sign-off recorded in incident review #401."]);
  await expect(remediation.getByText("Closed", { exact: true })).toBeVisible();
  await expect(remediation).toContainText("Post-merge sign-off recorded in incident review #401.");
});
