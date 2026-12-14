import { expect, test, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type {
  DataSubjectRequestDetail,
  DataSubjectRequestPage,
  DataSubjectRequestSummary,
  DsrEventKind,
  DsrSettings,
} from "../src/data-subject-requests/types";
import { expectChangedAsksFirst, expectUntouchedClosesAtOnce } from "./support/discard";
import { person } from "./support/people";
import { chosenPerson, memberPage } from "./support/personPicker";
import { recordsInWordsViolations } from "./support/recordsInWords";
import { expectGroupUnanswered } from "./support/submitReason";

const priya = person("priya-shah", "Priya Shah");
const omar = person("omar-haddad", "Omar Haddad");

const privacyOperator: WorkspaceAccess = {
  workspaceId: "northwind",
  memberId: priya.id,
  role: "operator",
  presets: ["compliance_manager"],
  capabilities: [
    { capability: "privacy", reach: "workspace" },
    { capability: "program_management", reach: "workspace" },
    { capability: "contribution", reach: "workspace" },
    { capability: "approval", reach: "workspace" },
  ],
};

const privacyAdminOperator: WorkspaceAccess = {
  workspaceId: "northwind",
  memberId: priya.id,
  role: "operator",
  presets: ["administrator", "compliance_manager"],
  capabilities: [
    { capability: "workspace_administration", reach: "workspace" },
    { capability: "privacy", reach: "workspace" },
    { capability: "program_management", reach: "workspace" },
    { capability: "contribution", reach: "workspace" },
    { capability: "approval", reach: "workspace" },
  ],
};

const nonPrivacyAdmin: WorkspaceAccess = {
  workspaceId: "northwind",
  memberId: "ada-lin",
  role: "operator",
  presets: ["administrator"],
  capabilities: [{ capability: "workspace_administration", reach: "workspace" }],
};

const reviewer: WorkspaceAccess = {
  workspaceId: "northwind",
  memberId: "daniel-okafor",
  role: "reviewer",
};

const defaultSettings: DsrSettings = {
  dueSoonDays: 7,
  retentionDays: 365,
  updatedAt: null,
};

type WireDsrEvent = {
  id: string;
  kind: DsrEventKind;
  actor: DataSubjectRequestDetail["createdBy"];
  occurredAt: string;
  detail: Record<string, unknown> | null;
};

type WireDsrDetail = Omit<DataSubjectRequestDetail, "events"> & {
  events: WireDsrEvent[];
};

function makeSummary(overrides: Partial<DataSubjectRequestSummary> = {}): DataSubjectRequestSummary {
  return {
    id: "201",
    requesterRef: "DSR-2026-001",
    receivedOn: "2026-01-31",
    intakeChannel: "email",
    processingRole: "controller",
    requesterType: "customer_user",
    requestTypes: ["access"],
    summary: "Copy of account profile and billing history.",
    ownerMemberId: priya.id,
    owner: priya,
    identityVerificationStatus: "pending",
    initialDueOn: "2026-02-28",
    effectiveDueOn: "2026-02-28",
    extensionApplied: false,
    extensionMonths: 0,
    clockPaused: false,
    totalPausedDays: 0,
    queueState: "on_track",
    outcome: null,
    respondedOn: null,
    answeredLate: false,
    closedAt: null,
    anonymisedAt: null,
    art19Applicable: false,
    art19NoticeStatus: "not_applicable",
    createdAt: "2026-01-31T09:00:00Z",
    updatedAt: "2026-01-31T09:00:00Z",
    ...overrides,
  };
}

function makeDetail(
  summary: DataSubjectRequestSummary,
  overrides: Partial<WireDsrDetail> = {},
): WireDsrDetail {
  return {
    ...summary,
    identityVerificationMethod: null,
    identityVerifiedOn: null,
    extensionReason: null,
    extensionNotifiedOn: null,
    extendedDueOn: null,
    extensionNoticeDueOn: summary.initialDueOn,
    deadlineRuleSummary: "One calendar month from receipt, clamped to month end (GDPR Art. 12(3)).",
    pauses: [],
    activePause: null,
    steps: {
      intakeDone: true,
      verificationDone: false,
      assessmentDone: false,
      executionDone: false,
      deliveryDone: false,
    },
    art19RecipientsNote: null,
    art19NotifiedOn: null,
    thirdPartyRightsRedacted: false,
    refusalReason: null,
    refusalLegalBasis: null,
    responseEvidenceRef: null,
    effectiveDueOnAtClose: null,
    closedBy: null,
    anonymisedBy: null,
    createdBy: priya,
    updatedBy: priya,
    affectedSystems: [
      {
        scopeEntryId: "51",
        name: "Customer billing service",
        kind: "system",
        executionStatus: "pending",
        completedOn: null,
        note: null,
      },
    ],
    selectedEngagementIds: [],
    events: [
      {
        id: "ev-1",
        kind: "created",
        actor: priya,
        occurredAt: "2026-01-31T09:00:00Z",
        detail: {
          requesterRef: summary.requesterRef,
          receivedOn: summary.receivedOn,
          initialDueOn: summary.initialDueOn,
          requestTypes: summary.requestTypes,
        },
      },
    ],
    eventsTotal: 1,
    eventsNextBefore: null,
    requesterDetails: {
      fullName: "Nadia Kowalski",
      contactEmail: "nadia.kowalski@example.test",
      contactDetails: "Account handle @nkowalski",
      identifyingNotes: "EU retail customer account",
    },
    ...overrides,
  };
}

function detailEnvelope(
  access: WorkspaceAccess,
  request: WireDsrDetail,
  canReadRequesterDetails: boolean,
  canManage: boolean,
  settings: DsrSettings = defaultSettings,
) {
  const safeRequest: WireDsrDetail = canReadRequesterDetails
    ? request
    : (() => {
      const { requesterDetails: _omitted, ...rest } = request;
      return rest;
    })();
  return {
    access,
    canReadRequesterDetails,
    canManage,
    settings,
    request: safeRequest,
  };
}

function listEnvelope(
  access: WorkspaceAccess,
  requests: DataSubjectRequestSummary[],
  canReadRequesterDetails: boolean,
  canManage: boolean,
): DataSubjectRequestPage {
  return {
    access,
    canReadRequesterDetails,
    canManage,
    settings: defaultSettings,
    counts: {
      total: requests.length,
      open: requests.filter((row) => row.closedAt === null).length,
      onTrack: requests.filter((row) => row.queueState === "on_track").length,
      dueSoon: requests.filter((row) => row.queueState === "due_soon").length,
      overdue: requests.filter((row) => row.queueState === "overdue").length,
      closedOnTime: requests.filter((row) => row.queueState === "closed_on_time").length,
      closedLate: requests.filter((row) => row.queueState === "closed_late").length,
      eligibleForRetention: 0,
    },
    requests,
    total: requests.length,
    nextBefore: null,
  };
}

async function openHeaderAction(page: Page, name: string) {
  await page.getByRole("button", { name: /^More actions for DSR-/ }).click();
  await page.getByRole("menuitem", { name, exact: true }).click();
}

function notifications(page: Page) {
  return page.getByRole("region", { name: "Notifications" });
}

async function routeBaseSession(page: Page, access: WorkspaceAccess) {
  await page.route("**/api/**", (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
  await page.route("**/api/session", (route) => route.fulfill({ json: access }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/workspace/members*", (route) =>
    route.fulfill({
      json: memberPage(access, [
        [priya.id, priya.displayName],
        [omar.id, omar.displayName],
      ]),
    }),
  );
  await page.route(/\/api\/program\/scope(?:\?|$)/, (route) =>
    route.fulfill({
      json: {
        access,
        entries: [
          {
            id: "51",
            kind: "system",
            name: "Customer billing service",
            description: "Stores invoices and subscription profile data.",
            createdAt: "2026-01-01T00:00:00Z",
            createdByMemberId: priya.id,
          },
        ],
        nextBefore: null,
      },
    }),
  );
}

test(
  "operator logs a new access request, verifies identity, pauses and resumes the clock, updates workflow, and records an on-time response",
  async ({ page }) => {
    await page.emulateMedia({ reducedMotion: "reduce" });
    await routeBaseSession(page, privacyOperator);
    let current = makeDetail(makeSummary());
    let created = false;
    const calls: Array<{ name: string; body: Record<string, unknown> }> = [];

    await page.route(/\/api\/data-subject-requests(?:\?|$)/, (route) => {
      if (route.request().method() === "POST") {
        const body = route.request().postDataJSON() as Record<string, unknown>;
        calls.push({ name: "create", body });
        created = true;
        current = makeDetail(
          makeSummary({
            id: "201",
            requesterRef: "DSR-2026-001",
            receivedOn: String(body.receivedOn),
            summary: String(body.summary),
          }),
          {
            requesterDetails: (body.requesterDetails as DataSubjectRequestDetail["requesterDetails"]) ?? null,
          },
        );
        return route.fulfill({
          status: 201,
          json: detailEnvelope(privacyOperator, current, true, true),
        });
      }
      return route.fulfill({
        json: listEnvelope(privacyOperator, created ? [current] : [], true, true),
      });
    });

    await page.route("**/api/data-subject-requests/201", (route) =>
      route.fulfill({ json: detailEnvelope(privacyOperator, current, true, true) }),
    );
    await page.route("**/api/data-subject-requests/201/identity", (route) => {
      const body = route.request().postDataJSON() as Record<string, unknown>;
      calls.push({ name: "identity", body });
      current = {
        ...current,
        identityVerificationStatus: body.status as DataSubjectRequestDetail["identityVerificationStatus"],
        identityVerificationMethod: (body.method as string | null) ?? null,
        identityVerifiedOn: (body.verifiedOn as string | null) ?? null,
        steps: { ...current.steps, verificationDone: true },
        events: [
          {
            id: "ev-2",
            kind: "identity_updated",
            actor: priya,
            occurredAt: "2026-02-07T10:00:00Z",
            detail: {
              status: body.status,
              method: body.method ?? null,
              verifiedOn: body.verifiedOn ?? null,
            },
          },
          ...current.events,
        ],
        eventsTotal: current.eventsTotal + 1,
      };
      return route.fulfill({ json: detailEnvelope(privacyOperator, current, true, true) });
    });
    await page.route("**/api/data-subject-requests/201/pause", (route) => {
      const body = route.request().postDataJSON() as Record<string, unknown>;
      calls.push({ name: "pause", body });
      const pause = {
        id: "p-1",
        reason: "identity_verification_wait" as const,
        note: (body.note as string | null) ?? null,
        pausedOn: String(body.pausedOn),
        resumedOn: null,
        pausedDays: 0,
        pausedBy: priya,
        resumedBy: null,
        createdAt: "2026-02-03T09:00:00Z",
      };
      current = { ...current, clockPaused: true, activePause: pause, pauses: [pause] };
      return route.fulfill({ json: detailEnvelope(privacyOperator, current, true, true) });
    });
    await page.route("**/api/data-subject-requests/201/resume", (route) => {
      const body = route.request().postDataJSON() as Record<string, unknown>;
      calls.push({ name: "resume", body });
      const finished = {
        ...current.pauses[0]!,
        resumedOn: String(body.resumedOn),
        pausedDays: 3,
        resumedBy: priya,
      };
      current = {
        ...current,
        clockPaused: false,
        totalPausedDays: 3,
        effectiveDueOn: "2026-03-03",
        activePause: null,
        pauses: [finished],
      };
      return route.fulfill({ json: detailEnvelope(privacyOperator, current, true, true) });
    });
    await page.route("**/api/data-subject-requests/201/workflow", (route) => {
      const body = route.request().postDataJSON() as Record<string, unknown>;
      calls.push({ name: "workflow", body });
      current = {
        ...current,
        steps: {
          intakeDone: Boolean(body.intakeDone),
          verificationDone: Boolean(body.verificationDone),
          assessmentDone: Boolean(body.assessmentDone),
          executionDone: Boolean(body.executionDone),
          deliveryDone: Boolean(body.deliveryDone),
        },
        thirdPartyRightsRedacted: Boolean(body.thirdPartyRightsRedacted),
      };
      return route.fulfill({ json: detailEnvelope(privacyOperator, current, true, true) });
    });
    await page.route("**/api/data-subject-requests/201/response", (route) => {
      const body = route.request().postDataJSON() as Record<string, unknown>;
      calls.push({ name: "response", body });
      current = {
        ...current,
        outcome: body.outcome as DataSubjectRequestDetail["outcome"],
        respondedOn: String(body.respondedOn),
        responseEvidenceRef: (body.responseEvidenceRef as string | null) ?? null,
        answeredLate: false,
        queueState: "closed_on_time",
        closedAt: "2026-02-20T12:00:00Z",
        closedBy: priya,
        effectiveDueOnAtClose: current.effectiveDueOn,
        steps: { ...current.steps, deliveryDone: true },
      };
      return route.fulfill({ json: detailEnvelope(privacyOperator, current, true, true) });
    });

    await page.goto("/data-subject-requests");
    await page.getByRole("button", { name: "Log request", exact: true }).first().click();

    const drawer = page.getByRole("dialog", { name: "Log data subject request" });
    await expect(drawer).toBeVisible();
    await drawer.getByLabel(/^Received on/).fill("2026-01-31");
    await drawer.getByRole("textbox", { name: /^Request summary/ }).fill("Copy of account profile and billing history.");
    await drawer.getByRole("textbox", { name: /^Full name/ }).fill("Nadia Kowalski");
    await drawer.getByRole("textbox", { name: /^Contact email/ }).fill("nadia.kowalski@example.test");
    await drawer.getByRole("button", { name: "Log request", exact: true }).click();

    await expect(notifications(page).getByText("DSR-2026-001 logged.")).toBeVisible();
    expect(calls[0]!.name).toBe("create");
    expect(calls[0]!.body).toMatchObject({
      receivedOn: "2026-01-31",
      requestTypes: ["access"],
      summary: "Copy of account profile and billing history.",
      requesterDetails: {
        fullName: "Nadia Kowalski",
        contactEmail: "nadia.kowalski@example.test",
      },
    });

    await page.goto("/data-subject-requests?request=201", { waitUntil: "domcontentloaded" });
    await expect(page.getByRole("heading", { level: 1, name: /DSR-2026-001/ })).toBeVisible();
    await expect(
      page
        .getByRole("navigation", { name: "Data subject request navigation" })
        .getByRole("link", { name: "Data subject requests", exact: true }),
    ).toHaveAttribute("href", /\/privacy\/requests/);
    await expect(page.getByText("Nadia Kowalski")).toBeVisible();
    await expect(page.getByText("nadia.kowalski@example.test")).toBeVisible();
    expect(recordsInWordsViolations(await page.locator("body").innerText(), "dsr-detail")).toEqual([]);

    // Step 1: pause and resume for identity-verification wait while identity is pending
    await openHeaderAction(page, "Pause clock for identity verification");
    const pauseDialog = page.getByRole("dialog", { name: "Pause clock for identity verification" });
    await pauseDialog.getByLabel(/^Paused on/).fill("2026-02-03");
    await pauseDialog.getByRole("textbox", { name: /^Wait note/ }).fill("Awaiting account email reply.");
    await pauseDialog.getByRole("button", { name: "Pause clock", exact: true }).click();
    await expect(notifications(page).getByText("Clock paused for identity verification.")).toBeVisible();
    expect(calls[1]!.body).toMatchObject({
      reason: "identity_verification_wait",
      pausedOn: "2026-02-03",
      note: "Awaiting account email reply.",
    });

    await page.getByRole("button", { name: "Resume clock", exact: true }).first().click();
    const resumeDialog = page.getByRole("dialog", { name: "Resume statutory clock" });
    await resumeDialog.getByLabel(/^Resumed on/).fill("2026-02-06");
    await resumeDialog.getByRole("button", { name: "Resume clock", exact: true }).click();
    await expect(notifications(page).getByText("Statutory clock resumed.")).toBeVisible();
    await expect(page.getByText("3 Mar 2026").first()).toBeVisible();

    // Step 2: verify identity from the header primary action; pause action disappears once verified
    await page.getByRole("button", { name: "Verify identity", exact: true }).click();
    const verifyDialog = page.getByRole("dialog", { name: "Update identity verification" });
    // It opens on the request's current status, never on Verified
    await expect(verifyDialog.getByRole("combobox", { name: /^Verification status/ })).toContainText("Pending");
    await expect(verifyDialog.getByLabel(/^Verified on/)).toHaveCount(0);
    await verifyDialog.getByRole("combobox", { name: /^Verification status/ }).click();
    await page.getByRole("option", { name: "Verified", exact: true }).click();
    await verifyDialog.getByRole("textbox", { name: /^Verification method/ }).fill("Authenticated account session");
    await verifyDialog.getByLabel(/^Verified on/).fill("2026-02-07");
    await verifyDialog.getByRole("button", { name: "Save verification", exact: true }).click();
    await expect(notifications(page).getByText("Identity verification updated.")).toBeVisible();
    expect(calls[3]!.body).toMatchObject({
      status: "verified",
      method: "Authenticated account session",
      verifiedOn: "2026-02-07",
    });
    await page.getByRole("button", { name: /^More actions for DSR-/ }).click();
    await expect(page.getByRole("menuitem", { name: "Pause clock for identity verification", exact: true })).toHaveCount(0);
    await page.keyboard.press("Escape");

    // Step 3: update workflow steps
    await page.getByRole("button", { name: "Update workflow", exact: true }).click();
    const workflowDialog = page.getByRole("dialog", { name: "Update workflow progress" });
    await workflowDialog.getByRole("checkbox", { name: /3\. Exemption and extension check/ }).check();
    await workflowDialog.getByRole("checkbox", { name: /Third-party rights/ }).check();
    await workflowDialog.getByRole("button", { name: "Save workflow", exact: true }).click();
    await expect(notifications(page).getByText("Workflow progress updated.")).toBeVisible();

    // Step 4: record an on-time response
    await page.getByRole("button", { name: "Record response", exact: true }).first().click();
    const responseDialog = page.getByRole("dialog", { name: "Record response and close request" });
    // It opens with no outcome chosen, and recording without one sends nothing
    await expect(responseDialog.getByRole("radio", { checked: true })).toHaveCount(0);
    await responseDialog.getByRole("button", { name: "Record response", exact: true }).click();
    await expectGroupUnanswered(responseDialog.getByRole("radiogroup", { name: /^Outcome/ }));
    expect(calls.filter((call) => call.name === "response")).toHaveLength(0);
    await responseDialog.getByRole("radio", { name: /^Fulfilled/ }).check();
    await responseDialog.getByLabel(/^Response date/).fill("2026-02-20");
    await responseDialog.getByRole("textbox", { name: /^Evidence reference/ }).fill("TICKET-8841");
    await responseDialog.getByRole("button", { name: "Record response", exact: true }).click();
    await expect(notifications(page).getByText("Response recorded and request closed.")).toBeVisible();

    await expect(page.getByText("Closed on time").first()).toBeVisible();
    await expect(page.getByText("Fulfilled").first()).toBeVisible();
    await expect(page.getByText("TICKET-8841")).toBeVisible();
    await expect(page.getByText("Permanently marked late")).toHaveCount(0);
  },
);

test(
  "extension dialog refuses missing reason or notification date, refuses notice after initial month, and accepts a valid Art. 12(3) extension",
  async ({ page }) => {
    await routeBaseSession(page, privacyOperator);
    let current = makeDetail(
      makeSummary({
        id: "202",
        requesterRef: "DSR-2026-002",
        receivedOn: "2026-01-31",
        initialDueOn: "2026-02-28",
        effectiveDueOn: "2026-02-28",
        identityVerificationStatus: "verified",
      }),
    );
    const extensionBodies: Array<Record<string, unknown>> = [];

    await page.route("**/api/data-subject-requests/202", (route) =>
      route.fulfill({ json: detailEnvelope(privacyOperator, current, true, true) }),
    );
    await page.route("**/api/data-subject-requests/202/extension", (route) => {
      const body = route.request().postDataJSON() as Record<string, unknown>;
      extensionBodies.push(body);
      current = {
        ...current,
        extensionApplied: true,
        extensionMonths: Number(body.additionalMonths),
        extensionReason: String(body.extensionReason),
        extensionNotifiedOn: String(body.extensionNotifiedOn),
        extendedDueOn: "2026-04-30",
        effectiveDueOn: "2026-04-30",
      };
      return route.fulfill({ json: detailEnvelope(privacyOperator, current, true, true) });
    });

    await page.goto("/data-subject-requests?request=202");
    await openHeaderAction(page, "Extend deadline");
    const dialog = page.getByRole("dialog", { name: "Extend statutory deadline" });

    // It opens with no number of months chosen; refused when months, notification date and reason are all blank
    await expect(dialog.getByRole("radio", { checked: true })).toHaveCount(0);
    await dialog.getByRole("button", { name: "Extend deadline", exact: true }).click();
    expect(extensionBodies).toHaveLength(0);
    await expectGroupUnanswered(dialog.getByRole("radiogroup", { name: /^Additional months/ }));
    await expect(dialog.getByLabel(/^Requester notified on/)).toHaveAttribute("aria-invalid", "true");
    await expect(dialog.getByRole("textbox", { name: /^Extension reason/ })).toHaveAttribute("aria-invalid", "true");
    await expect(dialog.locator("form").getByText(/date the requester was notified/i).last()).toBeVisible();
    await expect(dialog.locator("form").getByText(/reason for extending/i).last()).toBeVisible();

    // Refused when notification date is after the initial one-month due date
    await dialog.getByRole("radio", { name: "2 further calendar months" }).check();
    await dialog.getByLabel(/^Requester notified on/).fill("2026-03-05");
    await dialog.getByRole("textbox", { name: /^Extension reason/ }).fill("Multiple archived stores require manual review.");
    await dialog.getByRole("button", { name: "Extend deadline", exact: true }).click();
    expect(extensionBodies).toHaveLength(0);
    await expect(dialog.locator("form").getByText(/Notify the requester on or before/i)).toBeVisible();

    // Valid notification date on or before initial due date succeeds
    await dialog.getByLabel(/^Requester notified on/).fill("2026-02-20");
    await dialog.getByRole("button", { name: "Extend deadline", exact: true }).click();
    await expect(dialog).toHaveCount(0);
    await expect(notifications(page).getByText("Statutory deadline extended.")).toBeVisible();
    expect(extensionBodies).toEqual([
      {
        workspaceId: privacyOperator.workspaceId,
        memberId: privacyOperator.memberId,
        additionalMonths: 2,
        extensionReason: "Multiple archived stores require manual review.",
        extensionNotifiedOn: "2026-02-20",
      },
    ]);
    await expect(page.getByText("30 Apr 2026").first()).toBeVisible();
    await expect(page.getByText("Multiple archived stores require manual review.")).toBeVisible();
  },
);

test(
  "fulfilling a request whose identity is unverified warns before the save, still saves, and the closed record shows identity as not verified",
  async ({ page }) => {
    await routeBaseSession(page, privacyOperator);
    let current = makeDetail(
      makeSummary({ id: "204", requesterRef: "DSR-2026-004", identityVerificationStatus: "pending" }),
    );
    const responses: Array<Record<string, unknown>> = [];
    await page.route("**/api/data-subject-requests/204", (route) =>
      route.fulfill({ json: detailEnvelope(privacyOperator, current, true, true) }),
    );
    await page.route("**/api/data-subject-requests/204/response", (route) => {
      const body = route.request().postDataJSON() as Record<string, unknown>;
      responses.push(body);
      current = {
        ...current,
        outcome: body.outcome as DataSubjectRequestDetail["outcome"],
        respondedOn: String(body.respondedOn),
        queueState: "closed_on_time",
        closedAt: "2026-02-20T12:00:00Z",
        closedBy: priya,
        effectiveDueOnAtClose: current.effectiveDueOn,
      };
      return route.fulfill({ json: detailEnvelope(privacyOperator, current, true, true) });
    });

    await page.goto("/data-subject-requests?request=204");
    const facts = page.getByLabel("Request summary facts");
    await expect(facts).toContainText("Pending");
    await openHeaderAction(page, "Record response");
    const dialog = page.getByRole("dialog", { name: "Record response and close request" });
    const warning = dialog.getByRole("status").filter({ hasText: "identity is not verified" });
    await expect(warning).toHaveCount(0);
    await dialog.getByRole("radio", { name: /^Refused/ }).check();
    await expect(warning).toHaveCount(0);
    await dialog.getByRole("radio", { name: /^Partially fulfilled/ }).check();
    await expect(warning).toBeVisible();
    await dialog.getByRole("radio", { name: /^Fulfilled/ }).check();
    await expect(warning).toBeVisible();
    // The warning does not block the save.
    const submit = dialog.getByRole("button", { name: "Record response", exact: true });
    await expect(submit).toBeEnabled();
    await dialog.getByLabel(/^Response date/).fill("2026-02-20");
    await submit.click();
    await expect(notifications(page).getByText("Response recorded and request closed.")).toBeVisible();
    expect(responses).toHaveLength(1);
    expect(responses[0]).toMatchObject({ outcome: "fulfilled", respondedOn: "2026-02-20" });
    await expect(facts).toContainText("Not verified");
    await expect(facts).not.toContainText("Pending");
  },
);

test(
  "fulfilling a request whose identity is verified shows no identity warning",
  async ({ page }) => {
    await routeBaseSession(page, privacyOperator);
    const current = makeDetail(
      makeSummary({ id: "205", requesterRef: "DSR-2026-005", identityVerificationStatus: "verified" }),
    );
    await page.route("**/api/data-subject-requests/205", (route) =>
      route.fulfill({ json: detailEnvelope(privacyOperator, current, true, true) }),
    );
    await page.goto("/data-subject-requests?request=205");
    await page.getByRole("button", { name: "Record response", exact: true }).first().click();
    const dialog = page.getByRole("dialog", { name: "Record response and close request" });
    await dialog.getByRole("radio", { name: /^Fulfilled/ }).check();
    await expect(dialog.getByRole("radio", { name: /^Fulfilled/ })).toBeChecked();
    await expect(dialog.getByRole("status").filter({ hasText: "identity is not verified" })).toHaveCount(0);
  },
);

test(
  "late response permanently stays marked late after close and after destructive anonymisation via MoreMenu AlertDialog",
  async ({ page }) => {
    await routeBaseSession(page, privacyOperator);
    let current = makeDetail(
      makeSummary({
        id: "203",
        requesterRef: "DSR-2026-003",
        receivedOn: "2026-01-31",
        initialDueOn: "2026-02-28",
        effectiveDueOn: "2026-02-28",
        identityVerificationStatus: "verified",
        queueState: "overdue",
      }),
    );
    let anonymiseCalls = 0;

    await page.route("**/api/data-subject-requests/203", (route) =>
      route.fulfill({ json: detailEnvelope(privacyOperator, current, true, true) }),
    );
    await page.route("**/api/data-subject-requests/203/response", (route) => {
      const body = route.request().postDataJSON() as Record<string, unknown>;
      current = {
        ...current,
        outcome: body.outcome as DataSubjectRequestDetail["outcome"],
        respondedOn: String(body.respondedOn),
        answeredLate: true,
        queueState: "closed_late",
        closedAt: "2026-03-10T16:00:00Z",
        closedBy: priya,
        effectiveDueOnAtClose: "2026-02-28",
      };
      return route.fulfill({ json: detailEnvelope(privacyOperator, current, true, true) });
    });
    await page.route("**/api/data-subject-requests/203/anonymise", (route) => {
      anonymiseCalls += 1;
      current = {
        ...current,
        anonymisedAt: "2026-03-11T08:00:00Z",
        anonymisedBy: priya,
        requesterDetails: null,
        events: [
          {
            id: "ev-anon",
            kind: "anonymised",
            actor: priya,
            occurredAt: "2026-03-11T08:00:00Z",
            detail: { reason: "manual" },
          },
          ...current.events,
        ],
        eventsTotal: current.eventsTotal + 1,
      };
      return route.fulfill({ json: detailEnvelope(privacyOperator, current, true, true) });
    });

    await page.goto("/data-subject-requests?request=203");
    await page.getByRole("button", { name: "Record response", exact: true }).first().click();
    const responseDialog = page.getByRole("dialog", { name: "Record response and close request" });
    await responseDialog.getByRole("radio", { name: /^Fulfilled/ }).check();
    await responseDialog.getByLabel(/^Response date/).fill("2026-03-10");
    await expect(responseDialog.getByText(/permanently marked as answered late/i)).toBeVisible();
    await responseDialog.getByRole("button", { name: "Record response", exact: true }).click();

    await expect(page.getByText("Closed late").first()).toBeVisible();
    await expect(page.getByText("Permanently marked late")).toBeVisible();

    // Destructive anonymize action lives ONLY in MoreMenu, never as a visible top-level button
    await expect(page.getByRole("button", { name: /Anonymize/i })).toHaveCount(0);
    await page.getByRole("button", { name: "More actions for DSR-2026-003" }).click();
    await page.getByRole("menuitem", { name: "Anonymize requester details" }).click();

    const confirm = page.getByRole("alertdialog", { name: "Anonymize DSR-2026-003?" });
    await expect(confirm).toBeVisible();
    await confirm.getByRole("button", { name: "Cancel", exact: true }).click();
    expect(anonymiseCalls).toBe(0);

    await page.getByRole("button", { name: "More actions for DSR-2026-003" }).click();
    await page.getByRole("menuitem", { name: "Anonymize requester details" }).click();
    await confirm.getByRole("button", { name: "Anonymize request", exact: true }).click();

    await expect(notifications(page).getByText("DSR-2026-003 anonymized.")).toBeVisible();
    await expect.poll(() => anonymiseCalls).toBe(1);
    await expect(page.getByText("Nadia Kowalski")).toHaveCount(0);
    await expect(page.getByText("nadia.kowalski@example.test")).toHaveCount(0);
    // Late marker and statutory deadline audit trail permanently stay
    await expect(page.getByText("Permanently marked late")).toBeVisible();
    await expect(page.getByText("28 Feb 2026").first()).toBeVisible();
    await expect(page.getByText("Identifying details anonymized").first()).toBeVisible();
  },
);

test(
  "refusal outcome requires a reason and owner reassignment runs inline via OwnerField",
  async ({ page }) => {
    await routeBaseSession(page, privacyOperator);
    let current = makeDetail(
      makeSummary({
        id: "204",
        requesterRef: "DSR-2026-004",
        identityVerificationStatus: "verified",
        requestTypes: ["erasure"],
        art19Applicable: true,
        art19NoticeStatus: "pending",
      }),
    );
    const ownerPosts: Array<Record<string, unknown>> = [];
    const responsePosts: Array<Record<string, unknown>> = [];

    await page.route("**/api/data-subject-requests/204", (route) =>
      route.fulfill({ json: detailEnvelope(privacyOperator, current, true, true) }),
    );
    await page.route("**/api/data-subject-requests/204/owner", (route) => {
      const body = route.request().postDataJSON() as Record<string, unknown>;
      ownerPosts.push(body);
      current = { ...current, ownerMemberId: omar.id, owner: omar };
      return route.fulfill({ json: detailEnvelope(privacyOperator, current, true, true) });
    });
    await page.route("**/api/data-subject-requests/204/response", (route) => {
      const body = route.request().postDataJSON() as Record<string, unknown>;
      responsePosts.push(body);
      current = {
        ...current,
        outcome: "refused",
        respondedOn: String(body.respondedOn),
        refusalReason: String(body.refusalReason),
        refusalLegalBasis: (body.refusalLegalBasis as string | null) ?? null,
        queueState: "closed_on_time",
        closedAt: "2026-02-15T10:00:00Z",
        closedBy: priya,
      };
      return route.fulfill({ json: detailEnvelope(privacyOperator, current, true, true) });
    });

    await page.goto("/data-subject-requests?request=204");

    // Owner changes inline via the shared OwnerField in the summary facts strip, not a MoreMenu dialog
    await page.getByRole("button", { name: "More actions for DSR-2026-004" }).click();
    await expect(page.getByRole("menuitem", { name: "Change owner" })).toHaveCount(0);
    await page.keyboard.press("Escape");

    await page.getByRole("combobox", { name: "Owner: Priya Shah" }).click();
    await page.getByRole("dialog", { name: "Owner" }).getByRole("combobox").fill("Omar");
    await page.getByRole("option", { name: /Omar Haddad/ }).click();
    await expect(notifications(page).getByText("Owner updated.")).toBeVisible();
    expect(ownerPosts).toEqual([
      {
        workspaceId: privacyOperator.workspaceId,
        memberId: privacyOperator.memberId,
        ownerMemberId: omar.id,
      },
    ]);
    await expect(page.getByRole("combobox", { name: "Owner: Omar Haddad" })).toBeVisible();

    // Refusal requires a reason
    await page.getByRole("button", { name: "Record response", exact: true }).first().click();
    const dialog = page.getByRole("dialog", { name: "Record response and close request" });
    await dialog.getByRole("radio", { name: "Refused" }).check();
    await dialog.getByLabel(/^Response date/).fill("2026-02-15");
    await dialog.getByRole("button", { name: "Record response", exact: true }).click();
    expect(responsePosts).toHaveLength(0);
    await expect(dialog.locator("form").getByText(/reason for refusing/i)).toBeVisible();

    await dialog.getByRole("textbox", { name: /^Refusal reason/ }).fill("Statutory payroll retention obligation applies.");
    await dialog.getByRole("textbox", { name: /^Refusal legal basis/ }).fill("GDPR Art. 17(3)(b)");
    await dialog.getByRole("button", { name: "Record response", exact: true }).click();
    await expect(dialog).toHaveCount(0);
    await expect(notifications(page).getByText("Response recorded and request closed.")).toBeVisible();
    expect(responsePosts[0]).toMatchObject({
      outcome: "refused",
      refusalReason: "Statutory payroll retention obligation applies.",
      refusalLegalBasis: "GDPR Art. 17(3)(b)",
    });
    await expect(page.getByText("Statutory payroll retention obligation applies.")).toBeVisible();
  },
);

test(
  "privacy-capable operator reads restricted identifying details while non-privacy operator and reviewer see pseudonymous reference only",
  async ({ page }) => {
    const record = makeDetail(
      makeSummary({
        id: "205",
        requesterRef: "DSR-2026-005",
        identityVerificationStatus: "verified",
      }),
    );

    // 1. Privacy-capable operator sees full identifying details and management controls
    await routeBaseSession(page, privacyOperator);
    await page.route("**/api/data-subject-requests/205", (route) =>
      route.fulfill({ json: detailEnvelope(privacyOperator, record, true, true) }),
    );
    await page.goto("/data-subject-requests?request=205");
    await expect(page.getByText("Nadia Kowalski")).toBeVisible();
    await expect(page.getByText("nadia.kowalski@example.test")).toBeVisible();
    await expect(page.getByRole("button", { name: "Record response", exact: true }).first()).toBeVisible();

    // 2. Non-privacy operator (Administrator) sees pseudonymous ref only and zero write actions
    await page.unrouteAll();
    await routeBaseSession(page, nonPrivacyAdmin);
    await page.route("**/api/data-subject-requests/205", (route) =>
      route.fulfill({ json: detailEnvelope(nonPrivacyAdmin, record, false, false) }),
    );
    await page.goto("/data-subject-requests?request=205");
    await expect(page.getByRole("heading", { level: 1, name: /DSR-2026-005/ })).toBeVisible();
    await expect(page.getByText(/Restricted to workspace members with privacy access/i)).toBeVisible();
    await expect(page.getByText("Nadia Kowalski")).toHaveCount(0);
    await expect(page.getByText("nadia.kowalski@example.test")).toHaveCount(0);
    await expect(page.getByRole("button", { name: "Record response" })).toHaveCount(0);
    await expect(page.getByRole("button", { name: "Extend deadline" })).toHaveCount(0);
    await expect(page.getByRole("button", { name: "More actions for DSR-2026-005" })).toHaveCount(0);

    // 3. Reviewer sees pseudonymised selected row only; unshared / cross-workspace 404 shows not found
    await page.unrouteAll();
    await routeBaseSession(page, reviewer);
    await page.route("**/api/data-subject-requests/205", (route) =>
      route.fulfill({ json: detailEnvelope(reviewer, record, false, false) }),
    );
    await page.route("**/api/data-subject-requests/999", (route) =>
      route.fulfill({ status: 404, json: { error: "not_found" } }),
    );
    await page.goto("/data-subject-requests?request=205");
    await expect(page.getByRole("heading", { level: 1, name: /DSR-2026-005/ })).toBeVisible();
    await expect(page.getByText("Nadia Kowalski")).toHaveCount(0);
    await expect(page.getByRole("button", { name: "Verify identity" })).toHaveCount(0);

    await page.goto("/data-subject-requests?request=999");
    await expect(page.getByRole("heading", { level: 2, name: "Request not found" })).toBeVisible();
  },
);

test(
  "create form drawer guards unsaved edits on close and detail page handles missing records and retryable load errors",
  async ({ page }) => {
    await page.emulateMedia({ reducedMotion: "reduce" });
    await routeBaseSession(page, privacyOperator);
    const record = makeDetail(makeSummary({ id: "206", requesterRef: "DSR-2026-006" }));
    await page.route(/\/api\/data-subject-requests(?:\?|$)/, (route) =>
      route.fulfill({ json: listEnvelope(privacyOperator, [record], true, true) }),
    );

    await page.goto("/data-subject-requests");
    const openCreate = async () => {
      await page.getByRole("button", { name: "Log request", exact: true }).first().click();
      const drawer = page.getByRole("dialog", { name: "Log data subject request" });
      await expect(drawer).toBeVisible();
      return drawer;
    };

    await expectUntouchedClosesAtOnce(page, openCreate);
    await expectChangedAsksFirst(
      page,
      openCreate,
      async (drawer) => {
        await drawer.getByRole("textbox", { name: /^Request summary/ }).fill("Draft erasure request");
      },
      async (drawer) => {
        await expect(drawer.getByRole("textbox", { name: /^Request summary/ })).toHaveValue("Draft erasure request");
      },
      "Log data subject request",
    );

    // Malformed ID shows not found without issuing a detail request
    let malformedFetched = false;
    await page.route("**/api/data-subject-requests/not-an-id", (route) => {
      malformedFetched = true;
      return route.fulfill({ status: 400, json: { error: "invalid_id" } });
    });
    await page.goto("/data-subject-requests?request=not-an-id", { waitUntil: "domcontentloaded" });
    await expect(page.getByRole("heading", { level: 2, name: "Request not found" })).toBeVisible();
    await expect(
      page.getByRole("link", { name: "Back to data subject requests", exact: true }),
    ).toHaveAttribute("href", "/privacy/requests");
    expect(malformedFetched).toBe(false);

    // Server 500 shows error banner with Retry that recovers when retried
    let attempts = 0;
    await page.route("**/api/data-subject-requests/206", (route) => {
      attempts += 1;
      if (attempts === 1) return route.fulfill({ status: 500, json: { error: "internal" } });
      return route.fulfill({ json: detailEnvelope(privacyOperator, record, true, true) });
    });
    await page.goto("/data-subject-requests?request=206", { waitUntil: "domcontentloaded" });
    await expect(page.getByRole("alert")).toBeVisible();
    await page.getByRole("button", { name: "Retry", exact: true }).click();
    await expect(page.getByRole("heading", { level: 1, name: /DSR-2026-006/ })).toBeVisible();

    // Multi-field action drawers guard unsaved edits on close
    const openExtend = async () => {
      await openHeaderAction(page, "Extend deadline");
      const drawer = page.getByRole("dialog", { name: "Extend statutory deadline" });
      await expect(drawer).toBeVisible();
      return drawer;
    };
    await expectUntouchedClosesAtOnce(page, openExtend);
    await expectChangedAsksFirst(
      page,
      openExtend,
      async (drawer) => {
        await drawer.getByRole("textbox", { name: /^Extension reason/ }).fill("Draft archive review");
      },
      async (drawer) => {
        await expect(drawer.getByRole("textbox", { name: /^Extension reason/ })).toHaveValue("Draft archive review");
      },
      "Extend statutory deadline",
    );
  },
);

test("decodes real API audit event kinds and structured JSON detail payloads", async ({ page }) => {
  await routeBaseSession(page, privacyOperator);
  const record = makeDetail(makeSummary({ id: "207", requesterRef: "DSR-2026-007" }));
  const realEvents = [
    {
      id: "ev-5",
      kind: "anonymised",
      actor: priya,
      occurredAt: "2026-03-05T12:00:00Z",
      detail: { reason: "retention_policy", retentionDays: 30, cutoffDate: "2026-03-05" },
    },
    {
      id: "ev-4",
      kind: "closed",
      actor: priya,
      occurredAt: "2026-02-20T11:00:00Z",
      detail: { outcome: "fulfilled", respondedOn: "2026-02-20", effectiveDueOn: "2026-02-28", answeredLate: false },
    },
    {
      id: "ev-3",
      kind: "clock_resumed",
      actor: priya,
      occurredAt: "2026-02-06T10:00:00Z",
      detail: { resumedOn: "2026-02-06", pausedDays: 5 },
    },
    {
      id: "ev-2",
      kind: "edited",
      actor: priya,
      occurredAt: "2026-02-01T10:00:00Z",
      detail: { requestTypes: ["access", "erasure"] },
    },
    {
      id: "ev-1",
      kind: "created",
      actor: priya,
      occurredAt: "2026-01-31T09:00:00Z",
      detail: { requesterRef: "DSR-2026-007", receivedOn: "2026-01-31", initialDueOn: "2026-02-28", requestTypes: ["access"] },
    },
  ];
  await page.route("**/api/data-subject-requests/207", (route) =>
    route.fulfill({
      json: {
        ...detailEnvelope(privacyOperator, record, true, true),
        request: {
          ...record,
          events: realEvents,
          eventsTotal: realEvents.length,
          eventsNextBefore: null,
        },
      },
    }),
  );

  await page.goto("/data-subject-requests?request=207");
  const retentionSection = page.locator("section").filter({
    has: page.getByRole("heading", { level: 2, name: /Retention and audit trail/i }),
  });
  await expect(retentionSection).toContainText("Request logged");
  await expect(retentionSection).toContainText("Request details edited");
  await expect(retentionSection).toContainText("Statutory clock resumed");
  await expect(retentionSection).toContainText("Response recorded");
  await expect(retentionSection).toContainText("Identifying details anonymized");
  await expect(retentionSection).toContainText("31 Jan 2026");
  await expect(retentionSection).toContainText("5 days");
  await expect(retentionSection).toContainText("Fulfilled");
  await expect(retentionSection).toContainText("30-day retention policy");
});

test("allows Art. 12(3) extension notification within pause-adjusted initial month", async ({ page }) => {
  await routeBaseSession(page, privacyOperator);
  const completedPause = {
    id: "p-10",
    reason: "identity_verification_wait" as const,
    note: "Awaiting ID check",
    pausedOn: "2026-02-01",
    resumedOn: "2026-02-06",
    pausedDays: 5,
    pausedBy: priya,
    resumedBy: priya,
    createdAt: "2026-02-01T09:00:00Z",
  };
  let current = makeDetail(
    makeSummary({
      id: "208",
      requesterRef: "DSR-2026-008",
      receivedOn: "2026-01-31",
      initialDueOn: "2026-02-28",
      effectiveDueOn: "2026-03-05",
      totalPausedDays: 5,
    }),
    { pauses: [completedPause], extensionNoticeDueOn: "2026-03-05" },
  );
  const posted: Array<Record<string, unknown>> = [];

  await page.route("**/api/data-subject-requests/208", (route) =>
    route.fulfill({
      json: detailEnvelope(privacyOperator, current, true, true),
    }),
  );
  await page.route("**/api/data-subject-requests/208/extension", (route) => {
    const body = route.request().postDataJSON() as Record<string, unknown>;
    posted.push(body);
    current = {
      ...current,
      extensionApplied: true,
      extensionMonths: Number(body.additionalMonths),
      extensionReason: String(body.extensionReason),
      extensionNotifiedOn: String(body.extensionNotifiedOn),
      extendedDueOn: "2026-04-30",
      effectiveDueOn: "2026-05-05",
    };
    return route.fulfill({
      json: detailEnvelope(privacyOperator, current, true, true),
    });
  });

  await page.goto("/data-subject-requests?request=208");
  await openHeaderAction(page, "Extend deadline");
  const overlay = page.getByRole("dialog", { name: /Extend statutory deadline/i });
  await expect(overlay).toBeVisible();
  await overlay.getByRole("radio", { name: "2 further calendar months" }).check();
  await overlay.getByLabel(/^Requester notified on/).fill("2026-03-03");
  await overlay.getByRole("textbox", { name: /^Extension reason/ }).fill("Multi-system legal archive review.");
  await overlay.getByRole("button", { name: "Extend deadline", exact: true }).click();

  await expect.poll(() => posted.length).toBe(1);
  expect(posted[0]?.additionalMonths).toBe(2);
  expect(posted[0]?.extensionNotifiedOn).toBe("2026-03-03");
});

test("editing a request to clear all restricted PII fields sends requesterDetails null", async ({ page }) => {
  await routeBaseSession(page, privacyOperator);
  let current = makeDetail(
    makeSummary({
      id: "209",
      requesterRef: "DSR-2026-009",
      identityVerificationStatus: "verified",
    }),
  );
  const putBodies: Array<Record<string, unknown>> = [];

  await page.route("**/api/data-subject-requests/209", (route) => {
    if (route.request().method() === "PUT") {
      const body = route.request().postDataJSON() as Record<string, unknown>;
      putBodies.push(body);
      current = { ...current, requesterDetails: null };
      return route.fulfill({ json: detailEnvelope(privacyOperator, current, true, true) });
    }
    return route.fulfill({ json: detailEnvelope(privacyOperator, current, true, true) });
  });

  await page.goto("/data-subject-requests?request=209");
  await expect(page.getByText("Nadia Kowalski")).toBeVisible();

  await page.getByRole("button", { name: "More actions for DSR-2026-009" }).click();
  await page.getByRole("menuitem", { name: "Edit request" }).click();
  const drawer = page.getByRole("dialog", { name: "Edit data subject request" });
  await expect(drawer).toBeVisible();

  await drawer.getByRole("textbox", { name: /^Full name/ }).fill("");
  await drawer.getByRole("textbox", { name: /^Contact email/ }).fill("");
  await drawer.getByRole("textbox", { name: /^Contact details/ }).fill("");
  await drawer.getByRole("textbox", { name: /^Identifying notes/ }).fill("");
  await drawer.getByRole("button", { name: "Save changes", exact: true }).click();

  await expect(notifications(page).getByText("DSR-2026-009 updated.")).toBeVisible();
  expect(putBodies).toHaveLength(1);
  expect(putBodies[0] && "requesterDetails" in putBodies[0]).toBe(true);
  expect(putBodies[0]?.requesterDetails).toBeNull();
  await expect(page.getByText("Nadia Kowalski")).toHaveCount(0);
});

test("shows retention rule as Not set when unconfigured and pages older audit events", async ({ page }) => {
  await routeBaseSession(page, privacyOperator);
  const unsetSettings: DsrSettings = { dueSoonDays: null, retentionDays: null, updatedAt: null };
  const record = makeDetail(makeSummary({ id: "210", requesterRef: "DSR-2026-010" }), {
    events: [
      {
        id: "ev-20",
        kind: "workflow_updated",
        actor: priya,
        occurredAt: "2026-02-10T10:00:00Z",
        detail: { completedSteps: 3, thirdPartyRightsRedacted: false },
      },
    ],
    eventsTotal: 2,
    eventsNextBefore: "ev-20",
  });
  const eventQueries: string[] = [];

  await page.route("**/api/data-subject-requests/210", (route) =>
    route.fulfill({ json: detailEnvelope(privacyOperator, record, true, true, unsetSettings) }),
  );
  await page.route(/\/api\/data-subject-requests\/210\/events(?:\?|$)/, (route) => {
    eventQueries.push(new URL(route.request().url()).search);
    return route.fulfill({
      json: {
        access: privacyOperator,
        events: [
          {
            id: "ev-10",
            kind: "created",
            actor: priya,
            occurredAt: "2026-01-31T09:00:00Z",
            detail: { requesterRef: "DSR-2026-010", receivedOn: "2026-01-31", initialDueOn: "2026-02-28", requestTypes: ["access"] },
          },
        ],
        total: 2,
        nextBefore: null,
      },
    });
  });

  await page.goto("/data-subject-requests?request=210");
  const retentionSection = page.locator("section").filter({
    has: page.getByRole("heading", { level: 2, name: /Retention and audit trail/i }),
  });
  await expect(retentionSection).toContainText("Not set");
  await expect(retentionSection).toContainText("Workflow progress updated");

  const pagination = retentionSection.getByRole("navigation", { name: "Audit trail pages" });
  await pagination.getByRole("button", { name: /Next/i }).click();
  await expect(retentionSection).toContainText("Request logged");
  expect(eventQueries).toEqual(["?before=ev-20"]);

  await pagination.getByRole("button", { name: /Previous/i }).click();
  await expect(retentionSection).toContainText("Workflow progress updated");
});

test("after a change on page 2 of the audit timeline, page 2 shows the new count and the event that moved onto it", async ({ page }) => {
  await routeBaseSession(page, privacyOperator);
  const event = (id: string, kind: DsrEventKind, occurredAt: string) => ({ id, kind, actor: priya, occurredAt, detail: null });
  const workflow = event("ev-3", "workflow_updated", "2026-02-10T10:00:00Z");
  const edited = event("ev-2", "edited", "2026-02-05T10:00:00Z");
  const created = event("ev-1", "created", "2026-01-31T09:00:00Z");
  const ownerChanged = event("ev-4", "owner_changed", "2026-02-12T10:00:00Z");
  // The first page holds two events here; the API's page size does not matter to the timeline.
  let current = makeDetail(makeSummary({ id: "211", requesterRef: "DSR-2026-011" }), {
    events: [workflow, edited],
    eventsTotal: 3,
    eventsNextBefore: "ev-2",
  });
  const pages: Record<string, { events: unknown[]; total: number; nextBefore: string | null }> = {
    "ev-2": { events: [created], total: 3, nextBefore: null },
    "ev-3": { events: [edited, created], total: 4, nextBefore: null },
  };
  const eventQueries: string[] = [];
  await page.route("**/api/data-subject-requests/211", (route) =>
    route.fulfill({ json: detailEnvelope(privacyOperator, current, true, true) }),
  );
  await page.route(/\/api\/data-subject-requests\/211\/events(?:\?|$)/, (route) => {
    const before = new URL(route.request().url()).searchParams.get("before") ?? "";
    eventQueries.push(before);
    return route.fulfill({ json: { access: privacyOperator, ...pages[before]! } });
  });
  await page.route("**/api/data-subject-requests/211/owner", (route) => {
    current = { ...current, ownerMemberId: omar.id, owner: omar, events: [ownerChanged, workflow], eventsTotal: 4, eventsNextBefore: "ev-3" };
    return route.fulfill({ json: detailEnvelope(privacyOperator, current, true, true) });
  });

  await page.goto("/data-subject-requests?request=211");
  const retention = page.locator("section").filter({
    has: page.getByRole("heading", { level: 2, name: /Retention and audit trail/i }),
  });
  const timeline = retention.getByRole("list", { name: "Request audit trail" });
  const pagination = retention.getByRole("navigation", { name: "Audit trail pages" });
  await pagination.getByRole("button", { name: /Next/i }).click();
  await expect(timeline).toContainText("Request logged");
  await expect(retention).toContainText("3 events");

  await page.getByRole("combobox", { name: "Owner: Priya Shah" }).click();
  await page.getByRole("dialog", { name: "Owner" }).getByRole("combobox").fill("Omar");
  await page.getByRole("option", { name: /Omar Haddad/ }).click();
  await expect(notifications(page).getByText("Owner updated.")).toBeVisible();

  // Still page 2, now counted from the new first page: the edit event moved onto it.
  await expect(retention).toContainText("4 events");
  await expect(timeline).toContainText("Request details edited");
  await expect(timeline).toContainText("Request logged");
  await expect(timeline).not.toContainText("Owner changed");
  expect(eventQueries).toEqual(["ev-2", "ev-3"]);

  await pagination.getByRole("button", { name: /Previous/i }).click();
  await expect(timeline).toContainText("Owner changed");
  await expect(timeline).toContainText("Workflow progress updated");
});

test("a later audit timeline page that fails shows its error and Retry, never the first page's events", async ({ page }) => {
  await routeBaseSession(page, privacyOperator);
  const record = makeDetail(makeSummary({ id: "212", requesterRef: "DSR-2026-012" }), {
    events: [{ id: "ev-20", kind: "workflow_updated", actor: priya, occurredAt: "2026-02-10T10:00:00Z", detail: null }],
    eventsTotal: 2,
    eventsNextBefore: "ev-20",
  });
  let failing = true;
  await page.route("**/api/data-subject-requests/212", (route) =>
    route.fulfill({ json: detailEnvelope(privacyOperator, record, true, true) }),
  );
  await page.route(/\/api\/data-subject-requests\/212\/events(?:\?|$)/, (route) => (failing
    ? route.fulfill({ status: 500, json: { error: "database_unavailable" } })
    : route.fulfill({
      json: {
        access: privacyOperator,
        events: [{ id: "ev-10", kind: "created", actor: priya, occurredAt: "2026-01-31T09:00:00Z", detail: null }],
        total: 2,
        nextBefore: null,
      },
    })));

  await page.goto("/data-subject-requests?request=212");
  const retention = page.locator("section").filter({
    has: page.getByRole("heading", { level: 2, name: /Retention and audit trail/i }),
  });
  await expect(retention).toContainText("Workflow progress updated");
  await retention.getByRole("navigation", { name: "Audit trail pages" }).getByRole("button", { name: /Next/i }).click();

  const failure = retention.getByRole("alert").filter({ hasText: "Could not load older audit events" });
  await expect(failure).toBeVisible();
  await expect(retention).not.toContainText("Workflow progress updated");

  failing = false;
  await retention.getByRole("button", { name: "Retry", exact: true }).click();
  await expect(retention.getByRole("list", { name: "Request audit trail" })).toContainText("Request logged");
  await expect(failure).toHaveCount(0);
});

test("scope picker follows nextBefore pages, retries on error, and formats off-page kinds", async ({ page }) => {
  await routeBaseSession(page, privacyOperator);
  const record = makeDetail(
    makeSummary({ id: "211", requesterRef: "DSR-2026-011", identityVerificationStatus: "verified" }),
    {
      affectedSystems: [
        {
          scopeEntryId: "99",
          name: "Legacy warehouse",
          kind: "data_store",
          executionStatus: "pending",
          completedOn: null,
          note: null,
        },
      ],
    },
  );
  let scopeCalls = 0;

  await page.route("**/api/data-subject-requests/211", (route) =>
    route.fulfill({ json: detailEnvelope(privacyOperator, record, true, true) }),
  );
  await page.route(/\/api\/program\/scope(?:\?|$)/, (route) => {
    const before = new URL(route.request().url()).searchParams.get("before");
    scopeCalls += 1;
    if (scopeCalls === 1) {
      return route.fulfill({ status: 500, json: { error: "internal" } });
    }
    if (!before) {
      return route.fulfill({
        json: {
          access: privacyOperator,
          entries: [
            {
              id: "51",
              kind: "system",
              name: "Customer billing service",
              description: "Billing profiles.",
              createdAt: "2026-01-01T00:00:00Z",
              createdByMemberId: priya.id,
            },
          ],
          nextBefore: "51",
        },
      });
    }
    return route.fulfill({
      json: {
        access: privacyOperator,
        entries: [
          {
            id: "50",
            kind: "environment",
            name: "Support desk provider",
            description: "Ticket history.",
            createdAt: "2026-01-01T00:00:00Z",
            createdByMemberId: priya.id,
          },
        ],
        nextBefore: null,
      },
    });
  });

  await page.goto("/data-subject-requests?request=211");
  await page.getByRole("button", { name: "More actions for DSR-2026-011" }).click();
  await page.getByRole("menuitem", { name: "Edit request" }).click();
  const drawer = page.getByRole("dialog", { name: "Edit data subject request" });
  await expect(drawer).toBeVisible();

  // First load fails: warning banner appears with Retry while off-page selection stays visible.
  await expect(drawer).toContainText("Legacy warehouse");
  await expect(drawer).toContainText("Could not load program scope");
  const retry = drawer.getByRole("button", { name: "Retry", exact: true });
  await expect(retry).toBeVisible();

  // Retry fetches page 1 and follows nextBefore to page 2; opening the picker shows all options and readable kind.
  await retry.click();
  await expect(drawer.getByText("Could not load program scope")).toHaveCount(0);
  await drawer.getByRole("combobox", { name: /Affected systems/i }).click();
  await expect(page.getByRole("option", { name: /Legacy warehouse/i })).toContainText("Data store");
  await expect(page.getByRole("option", { name: /Legacy warehouse/i })).not.toContainText("data_store");
  await expect(page.getByRole("option", { name: /Customer billing service/i })).toBeVisible();
  await expect(page.getByRole("option", { name: /Support desk provider/i })).toBeVisible();
});

test(
  "accepting an erasure request opens per-system remediation tasks, blocks closure until all tasks close, and updates system status on task closure",
  async ({ page }) => {
    await routeBaseSession(page, privacyOperator);
    let current = makeDetail(
      makeSummary({
        id: "212",
        requesterRef: "DSR-2026-012",
        identityVerificationStatus: "verified",
        requestTypes: ["erasure", "restriction"],
        art19Applicable: true,
        art19NoticeStatus: "pending",
      }),
      {
        affectedSystems: [
          {
            scopeEntryId: "51",
            name: "Customer billing service",
            kind: "system",
            executionStatus: "pending",
            completedOn: null,
            note: null,
          },
          {
            scopeEntryId: "52",
            name: "Support CRM",
            kind: "system",
            executionStatus: "pending",
            completedOn: null,
            note: null,
          },
        ],
      },
    );

    const acceptPosts: Array<Record<string, unknown>> = [];
    const workflowPosts: Array<Record<string, unknown>> = [];
    const reassignPosts: Array<Record<string, unknown>> = [];
    const closePosts: Array<{ taskId: string; body: Record<string, unknown> }> = [];
    const responsePosts: Array<Record<string, unknown>> = [];
    let task902Fetches = 0;

    const makeRemediationTaskPayload = (
      id: string,
      scopeEntryId: string,
      systemName: string,
      owner: typeof priya,
      status: "open" | "verified",
      closureNote: string | null,
    ) => ({
      id,
      sourceKind: "data_subject_request",
      sourceId: `212:${scopeEntryId}`,
      checkId: null,
      title: `DSR-2026-012 · ${systemName}`,
      targetName: systemName,
      provider: null,
      failedAt: "2026-02-02T09:00:00Z",
      owner,
      unowned: false,
      severity: null,
      defaultDueOn: null,
      dueOn: "2026-02-28",
      dueReason: null,
      overdue: false,
      status,
      closedBy: status === "verified" ? "decision" : null,
      proofCheckId: null,
      proofCheckedAt: null,
      fixDocument: null,
      fixedAt: null,
      fixedBy: null,
      selfVerified: false,
      fixerMayVerify: false,
      closureNote,
      vendor: null,
      dataSubjectRequest: {
        dsrId: "212",
        requesterRef: "DSR-2026-012",
        requestTypes: ["erasure", "restriction"],
        scopeEntryId,
        systemName,
        systemKind: "system",
      },
      checkDetail: null,
      verifiedAt: status === "verified" ? "2026-02-10T12:00:00Z" : null,
      verifiedBy: status === "verified" ? priya : null,
      history: [
        {
          kind: "assigned",
          actor: priya,
          owner,
          recordedAt: "2026-02-02T09:00:00Z",
          dueOn: "2026-02-28",
          note: null,
          fixDocument: null,
        },
      ],
    });

    await page.route("**/api/data-subject-requests/212", (route) =>
      route.fulfill({ json: detailEnvelope(privacyOperator, current, true, true) }),
    );
    await page.route("**/api/data-subject-requests/212/accept", (route) => {
      const body = route.request().postDataJSON() as Record<string, unknown>;
      acceptPosts.push(body);
      const assignments = new Map(
        ((body.systemAssignments as Array<{ scopeEntryId: string; ownerMemberId: string }>) ?? []).map(
          (item) => [item.scopeEntryId, item.ownerMemberId === omar.id ? omar : priya],
        ),
      );
      current = {
        ...current,
        acceptedAt: "2026-02-02T09:00:00Z",
        acceptedBy: priya,
        steps: { ...current.steps, assessmentDone: true },
        affectedSystems: [
          {
            ...current.affectedSystems[0]!,
            remediationTask: {
              id: "901",
              status: "open",
              owner: assignments.get("51") ?? priya,
              unowned: false,
              severity: null,
              dueOn: "2026-02-28",
              overdue: false,
              closureNote: null,
            },
          },
          {
            ...current.affectedSystems[1]!,
            remediationTask: {
              id: "902",
              status: "open",
              owner: assignments.get("52") ?? priya,
              unowned: false,
              severity: null,
              dueOn: "2026-02-28",
              overdue: false,
              closureNote: null,
            },
          },
        ],
        events: [
          {
            id: "ev-2",
            kind: "accepted",
            actor: priya,
            occurredAt: "2026-02-02T09:00:00Z",
            detail: { taskCount: 2, dueOn: "2026-02-28" },
          },
          ...current.events,
        ],
        eventsTotal: 2,
      };
      return route.fulfill({ json: detailEnvelope(privacyOperator, current, true, true) });
    });
    await page.route("**/api/data-subject-requests/212/workflow", (route) => {
      const body = route.request().postDataJSON() as Record<string, unknown>;
      workflowPosts.push(body);
      const updates = (body.systemUpdates as Array<{
        scopeEntryId: string;
        executionStatus: "pending" | "completed" | "not_applicable";
        completedOn: string | null;
        note: string | null;
      }> | undefined) ?? [];
      const updatesById = new Map(updates.map((item) => [item.scopeEntryId, item]));
      current = {
        ...current,
        steps: {
          intakeDone: Boolean(body.intakeDone),
          verificationDone: Boolean(body.verificationDone),
          assessmentDone: Boolean(body.assessmentDone),
          executionDone: Boolean(body.executionDone),
          deliveryDone: Boolean(body.deliveryDone),
        },
        thirdPartyRightsRedacted: Boolean(body.thirdPartyRightsRedacted),
        affectedSystems: current.affectedSystems.map((sys) => {
          const patch = updatesById.get(sys.scopeEntryId);
          return patch ? { ...sys, note: patch.note } : sys;
        }),
      };
      return route.fulfill({ json: detailEnvelope(privacyOperator, current, true, true) });
    });
    await page.route("**/api/data-subject-requests/212/systems/52/owner", (route) => {
      const body = route.request().postDataJSON() as Record<string, unknown>;
      reassignPosts.push(body);
      current = {
        ...current,
        affectedSystems: current.affectedSystems.map((sys) =>
          sys.scopeEntryId === "52" && sys.remediationTask
            ? { ...sys, remediationTask: { ...sys.remediationTask, owner: priya } }
            : sys,
        ),
      };
      return route.fulfill({ json: detailEnvelope(privacyOperator, current, true, true) });
    });
    await page.route("**/api/remediations/901/close", (route) => {
      const body = route.request().postDataJSON() as Record<string, unknown>;
      const note = String(body.note);
      closePosts.push({ taskId: "901", body });
      current = {
        ...current,
        affectedSystems: current.affectedSystems.map((sys) =>
          sys.scopeEntryId === "51" && sys.remediationTask
            ? {
              ...sys,
              executionStatus: "completed",
              completedOn: "2026-02-10",
              note,
              remediationTask: { ...sys.remediationTask, status: "verified", closureNote: note },
            }
            : sys,
        ),
        events: [
          {
            id: "ev-3",
            kind: "system_task_closed",
            actor: priya,
            occurredAt: "2026-02-10T12:00:00Z",
            detail: { taskId: "901", scopeEntryId: "51", closedBy: "decision" },
          },
          ...current.events,
        ],
        eventsTotal: current.eventsTotal + 1,
      };
      return route.fulfill({
        json: makeRemediationTaskPayload("901", "51", "Customer billing service", priya, "verified", note),
      });
    });
    await page.route("**/api/remediations/902", (route) => {
      task902Fetches += 1;
      const crm = current.affectedSystems.find((sys) => sys.scopeEntryId === "52");
      const task = crm?.remediationTask;
      return route.fulfill({
        json: makeRemediationTaskPayload(
          "902",
          "52",
          "Support CRM",
          task?.owner ?? priya,
          task?.status === "verified" ? "verified" : "open",
          task?.closureNote ?? null,
        ),
      });
    });
    await page.route("**/api/remediations/902/close", (route) => {
      const body = route.request().postDataJSON() as Record<string, unknown>;
      const note = String(body.note);
      closePosts.push({ taskId: "902", body });
      current = {
        ...current,
        affectedSystems: current.affectedSystems.map((sys) =>
          sys.scopeEntryId === "52" && sys.remediationTask
            ? {
              ...sys,
              executionStatus: "completed",
              completedOn: "2026-02-11",
              note,
              remediationTask: { ...sys.remediationTask, status: "verified", closureNote: note },
            }
            : sys,
        ),
        events: [
          {
            id: "ev-4",
            kind: "system_task_closed",
            actor: priya,
            occurredAt: "2026-02-11T12:00:00Z",
            detail: { taskId: "902", scopeEntryId: "52", closedBy: "decision" },
          },
          ...current.events,
        ],
        eventsTotal: current.eventsTotal + 1,
      };
      return route.fulfill({
        json: makeRemediationTaskPayload("902", "52", "Support CRM", priya, "verified", note),
      });
    });
    await page.route("**/api/data-subject-requests/212/response", (route) => {
      const body = route.request().postDataJSON() as Record<string, unknown>;
      responsePosts.push(body);
      current = {
        ...current,
        outcome: "fulfilled",
        respondedOn: String(body.respondedOn),
        queueState: "closed_on_time",
        closedAt: "2026-02-12T10:00:00Z",
        closedBy: priya,
      };
      return route.fulfill({ json: detailEnvelope(privacyOperator, current, true, true) });
    });

    await page.goto("/data-subject-requests?request=212");

    // Pre-acceptance actionable DSR shows Accept request as header primary and at most one Record response button in Outcome.
    const outcomeSection = page.locator("section").filter({
      has: page.getByRole("heading", { level: 2, name: /Outcome and response/i }),
    });
    await expect(outcomeSection.getByRole("button", { name: "Record response", exact: true })).toHaveCount(1);

    // 1. Accept the verified erasure/restriction DSR, assigning Support CRM to Omar.
    await page.getByRole("button", { name: "Accept request", exact: true }).click();
    const acceptDrawer = page.getByRole("dialog", { name: "Accept request and open system tasks" });
    await expect(acceptDrawer).toBeVisible();
    await expect(chosenPerson(acceptDrawer, "Customer billing service assignee")).toContainText("Priya Shah");
    await chosenPerson(acceptDrawer, "Support CRM assignee").click();
    await acceptDrawer.getByRole("combobox", { name: /^Support CRM assignee/ }).fill("Omar");
    await page.getByRole("option", { name: /Omar Haddad/ }).click();

    // Multi-system accept drawer prompts before discarding changed assignees.
    await acceptDrawer.getByRole("button", { name: "Cancel", exact: true }).click();
    const discardDialog = page.getByRole("alertdialog", { name: "Discard changes?" });
    await expect(discardDialog).toBeVisible();
    await discardDialog.getByRole("button", { name: "Keep editing", exact: true }).click();
    await expect(discardDialog).toBeHidden();
    await expect(acceptDrawer).toBeVisible();
    await expect(chosenPerson(acceptDrawer, "Support CRM assignee")).toContainText("Omar Haddad");
    await acceptDrawer.getByRole("button", { name: "Cancel", exact: true }).click();
    await expect(discardDialog).toBeVisible();
    await discardDialog.getByRole("button", { name: "Discard changes", exact: true }).click();
    await expect(acceptDrawer).toBeHidden();
    expect(acceptPosts).toHaveLength(0);

    await page.getByRole("button", { name: "Accept request", exact: true }).click();
    await expect(acceptDrawer).toBeVisible();
    await expect(chosenPerson(acceptDrawer, "Support CRM assignee")).toContainText("Priya Shah");
    await chosenPerson(acceptDrawer, "Support CRM assignee").click();
    await acceptDrawer.getByRole("combobox", { name: /^Support CRM assignee/ }).fill("Omar");
    await page.getByRole("option", { name: /Omar Haddad/ }).click();
    await acceptDrawer.getByRole("button", { name: "Accept and open 2 tasks", exact: true }).click();
    await expect(notifications(page).getByText(/2 system remediation tasks opened/i)).toBeVisible();

    expect(acceptPosts).toHaveLength(1);
    expect(acceptPosts[0]).toMatchObject({
      workspaceId: privacyOperator.workspaceId,
      memberId: privacyOperator.memberId,
      systemAssignments: [
        { scopeEntryId: "51", ownerMemberId: priya.id },
        { scopeEntryId: "52", ownerMemberId: omar.id },
      ],
    });
    expect(typeof acceptPosts[0]!.requestId).toBe("string");

    // Both systems show open tasks and audit trail renders clean human prose.
    const systemsList = page.getByRole("list", { name: "Affected systems" });
    await expect(systemsList).toContainText("Customer billing service");
    await expect(systemsList).toContainText("Support CRM");
    await expect(systemsList).toContainText("Omar Haddad");
    await expect(page.getByText("0 of 2 system tasks closed")).toBeVisible();
    await expect(page.getByText("Request accepted and system tasks opened")).toBeVisible();
    expect(recordsInWordsViolations(await page.locator("body").innerText(), "dsr-detail")).toEqual([]);

    // 2. Manual execution status selector is disabled in Update workflow for task-backed systems,
    // and saving an unrelated workflow edit omits unchanged task-backed systems from systemUpdates.
    await page.getByRole("button", { name: "Update workflow", exact: true }).click();
    const workflowDrawer = page.getByRole("dialog", { name: "Update workflow progress" });
    await expect(workflowDrawer.getByRole("combobox", { name: /^Customer billing service/ })).toBeDisabled();
    await expect(workflowDrawer.getByRole("combobox", { name: /^Support CRM/ })).toBeDisabled();
    await workflowDrawer.getByRole("checkbox", { name: /Third-party rights/ }).check();
    await workflowDrawer.getByRole("button", { name: "Save workflow", exact: true }).click();
    await expect(workflowDrawer).toBeHidden();
    expect(workflowPosts).toHaveLength(1);
    expect(workflowPosts[0]).not.toHaveProperty("systemUpdates");

    // Editing one system's execution note submits only that changed system in systemUpdates.
    await page.getByRole("button", { name: "Update workflow", exact: true }).click();
    await expect(workflowDrawer).toBeVisible();
    await workflowDrawer.getByRole("textbox", { name: /^Support CRM execution note/ }).fill(
      "Awaiting CRM export confirmation.",
    );
    await workflowDrawer.getByRole("button", { name: "Save workflow", exact: true }).click();
    await expect(workflowDrawer).toBeHidden();
    expect(workflowPosts).toHaveLength(2);
    expect(workflowPosts[1]!.systemUpdates).toEqual([
      {
        scopeEntryId: "52",
        executionStatus: "pending",
        completedOn: null,
        note: "Awaiting CRM export confirmation.",
      },
    ]);

    // 3. While tasks remain open, Record response is hidden from header and MoreMenu while Outcome explains the blocker.
    await expect(page.getByRole("button", { name: "Record response", exact: true })).toHaveCount(0);
    await page.getByRole("button", { name: "More actions for DSR-2026-012" }).click();
    await expect(page.getByRole("menuitem", { name: "Record response" })).toHaveCount(0);
    await page.keyboard.press("Escape");
    await expect(outcomeSection).toContainText(/Close all 2 open system remediation tasks/i);
    expect(responsePosts).toHaveLength(0);

    // 4. Close Customer billing service task with note -> system status updates to Completed; 1 open task still hides Record response.
    await page.getByRole("button", { name: "More actions for Customer billing service task" }).click();
    await page.getByRole("menuitem", { name: "Close task with note" }).click();
    const closeBillingDrawer = page.getByRole("dialog", { name: "Close task for Customer billing service" });
    await closeBillingDrawer.getByRole("textbox", { name: /^Closure note/ }).fill(
      "Deleted customer billing profile rows after verification.",
    );
    await closeBillingDrawer.getByRole("button", { name: "Close task", exact: true }).click();
    await expect(notifications(page).getByText(/Customer billing service task closed/i)).toBeVisible();
    expect(closePosts).toHaveLength(1);
    await expect(page.getByText("1 of 2 system tasks closed")).toBeVisible();
    await expect(systemsList).toContainText("Completed");
    await expect(page.getByRole("button", { name: "Record response", exact: true })).toHaveCount(0);
    await expect(outcomeSection).toContainText(/Close the remaining open system remediation task/i);

    // 5. Reassign Support CRM task from Omar to Priya, then inspect it in RemediationTaskDrawer.
    await page.getByRole("button", { name: "More actions for Support CRM task" }).click();
    await page.getByRole("menuitem", { name: "Change assignee" }).click();
    const reassignDialog = page.getByRole("dialog", { name: "Change system task assignee" });
    await chosenPerson(reassignDialog, "Assignee").click();
    await reassignDialog.getByRole("combobox", { name: /^Assignee/ }).fill("Priya");
    await page.getByRole("option", { name: /Priya Shah/ }).click();
    await reassignDialog.getByRole("button", { name: "Save assignee", exact: true }).click();
    await expect(notifications(page).getByText(/Assignee updated for Support CRM/i)).toBeVisible();
    expect(reassignPosts).toEqual([
      { workspaceId: privacyOperator.workspaceId, memberId: privacyOperator.memberId, ownerMemberId: priya.id },
    ]);

    await systemsList.getByRole("button", { name: /Open task$/ }).nth(1).click();
    const taskDrawer = page.getByRole("dialog", { name: "DSR-2026-012 · Support CRM" });
    await expect(taskDrawer).toBeVisible();
    await expect(taskDrawer).toContainText("DSR-2026-012");
    await expect(taskDrawer).toContainText("Support CRM");
    await expect(taskDrawer).not.toContainText("Nadia Kowalski");
    expect(task902Fetches).toBe(1);

    // Parent DSR detail refetch while RemediationTaskDrawer is open must not re-fetch the task or clear entered fix values.
    await taskDrawer.locator('input[type="file"]').setInputFiles({
      name: "crm-erasure-proof.pdf",
      mimeType: "application/pdf",
      buffer: Buffer.from("%PDF-1.7 crm erasure proof"),
    });
    await taskDrawer.getByLabel("Document title").fill("Support CRM erasure proof");
    await expect(taskDrawer.getByRole("button", { name: "Record fix", exact: true })).toBeEnabled();

    current = { ...current, summary: "Erasure summary refreshed while task drawer stayed open." };
    const parentRefetch = page.waitForResponse(
      (res) =>
        res.request().method() === "GET"
        && /\/api\/data-subject-requests\/212$/.test(res.url())
        && res.status() === 200,
    );
    await page.evaluate(() => window.dispatchEvent(new Event("visibilitychange")));
    await parentRefetch;
    await expect(page.getByText("Erasure summary refreshed while task drawer stayed open.")).toBeVisible();
    expect(task902Fetches).toBe(1);
    await expect(taskDrawer.getByLabel("Document title")).toHaveValue("Support CRM erasure proof");
    await expect(taskDrawer.getByRole("button", { name: "Record fix", exact: true })).toBeEnabled();

    await taskDrawer.getByRole("button", { name: "Cancel", exact: true }).click();
    await page.getByRole("alertdialog", { name: "Discard changes?" }).getByRole("button", { name: "Discard changes" }).click();
    await expect(taskDrawer).toBeHidden();

    // 6. Close remaining Support CRM task -> Record response appears and recording response succeeds.
    await page.getByRole("button", { name: "More actions for Support CRM task" }).click();
    await page.getByRole("menuitem", { name: "Close task with note" }).click();
    const closeCrmDrawer = page.getByRole("dialog", { name: "Close task for Support CRM" });
    await closeCrmDrawer.getByRole("textbox", { name: /^Closure note/ }).fill(
      "Anonymised Support CRM contact profile.",
    );
    await closeCrmDrawer.getByRole("button", { name: "Close task", exact: true }).click();
    await expect(page.getByText("All 2 system tasks closed")).toBeVisible();

    const recordResponse = page.getByRole("button", { name: "Record response", exact: true }).first();
    await expect(recordResponse).toBeVisible();
    await recordResponse.click();
    const closeDialog = page.getByRole("dialog", { name: "Record response and close request" });
    await closeDialog.getByRole("radio", { name: /^Fulfilled/ }).check();
    await closeDialog.getByLabel(/^Response date/).fill("2026-02-12");
    await closeDialog.getByRole("button", { name: "Record response", exact: true }).click();
    await expect(notifications(page).getByText("Response recorded and request closed.")).toBeVisible();
    expect(responsePosts).toHaveLength(1);
    expect(responsePosts[0]).toMatchObject({ outcome: "fulfilled", respondedOn: "2026-02-12" });
  },
);

test(
  "admin-owned rectification request leaves accept assignees explicit and recovers cleanly from invalid remediation owner",
  async ({ page }) => {
    await routeBaseSession(page, privacyOperator);
    const ada = person("ada-lin", "Ada Lin");
    let current = makeDetail(
      makeSummary({
        id: "213",
        requesterRef: "DSR-2026-013",
        ownerMemberId: ada.id,
        owner: ada,
        identityVerificationStatus: "verified",
        requestTypes: ["rectification"],
        art19Applicable: true,
        art19NoticeStatus: "pending",
      }),
    );
    const seenRequestIds: string[] = [];

    await page.route("**/api/workspace/members*", (route) =>
      route.fulfill({
        json: memberPage(privacyOperator, [
          [ada.id, ada.displayName],
          [priya.id, priya.displayName],
        ]),
      }),
    );
    await page.route("**/api/data-subject-requests/213", (route) =>
      route.fulfill({ json: detailEnvelope(privacyOperator, current, true, true) }),
    );
    await page.route("**/api/data-subject-requests/213/accept", (route) => {
      const body = route.request().postDataJSON() as {
        requestId: string;
        systemAssignments?: Array<{ scopeEntryId: string; ownerMemberId: string }>;
      };
      seenRequestIds.push(body.requestId);
      const chosen = body.systemAssignments?.[0]?.ownerMemberId;
      if (chosen === ada.id) {
        return route.fulfill({ status: 400, json: { error: "invalid_remediation_owner" } });
      }
      current = {
        ...current,
        acceptedAt: "2026-02-02T09:00:00Z",
        acceptedBy: priya,
        affectedSystems: [
          {
            ...current.affectedSystems[0]!,
            remediationTask: {
              id: "903",
              status: "open",
              owner: priya,
              unowned: false,
              severity: null,
              dueOn: "2026-02-28",
              overdue: false,
              closureNote: null,
            },
          },
        ],
      };
      return route.fulfill({ json: detailEnvelope(privacyOperator, current, true, true) });
    });

    await page.goto("/data-subject-requests?request=213");
    await page.getByRole("button", { name: "Accept request", exact: true }).click();
    const drawer = page.getByRole("dialog", { name: "Accept request and open system tasks" });

    // Admin-owned DSR does NOT pre-fill an invalid admin assignee.
    await expect(chosenPerson(drawer, "Customer billing service assignee")).toHaveCount(0);
    await drawer.getByRole("button", { name: "Accept and open task", exact: true }).click();
    expect(seenRequestIds).toHaveLength(0);
    await expect(drawer.locator("form")).toContainText(/Choose an assignee/i);

    // Selecting an admin surfaces invalid_remediation_owner cleanly; switching to Priya uses a fresh requestId and succeeds.
    await drawer.getByRole("combobox", { name: /^Customer billing service assignee/ }).fill("Ada");
    await page.getByRole("option", { name: /Ada Lin/ }).click();
    await drawer.getByRole("button", { name: "Accept and open task", exact: true }).click();
    await expect(drawer.locator('[role="alert"]:not([data-astryx-modal-live-region])')).toBeVisible();
    await expect(drawer).not.toContainText("invalid_remediation_owner");
    expect(seenRequestIds).toHaveLength(1);

    await chosenPerson(drawer, "Customer billing service assignee").click();
    await drawer.getByRole("combobox", { name: /^Customer billing service assignee/ }).fill("Priya");
    await page.getByRole("option", { name: /Priya Shah/ }).click();
    await drawer.getByRole("button", { name: "Accept and open task", exact: true }).click();
    await expect(notifications(page).getByText(/1 system remediation task opened/i)).toBeVisible();
    expect(seenRequestIds).toHaveLength(2);
    expect(seenRequestIds[1]).not.toBe(seenRequestIds[0]);
  },
);

test(
  "gates DSR task opening by contribution capability, hides internal operator status on closed tasks and for reviewers, and validates unowned reassignment",
  async ({ page }) => {
    const ada = person("ada-lin", "Ada Lin");
    const adaReviewerView = { id: ada.id, displayName: ada.displayName };
    const omarReviewerView = { id: omar.id, displayName: omar.displayName };
    const contributorWithDsrRead: WorkspaceAccess = {
      workspaceId: "northwind",
      memberId: omar.id,
      role: "operator",
      presets: ["administrator", "contributor"],
      capabilities: [
        { capability: "workspace_administration", reach: "workspace" },
        { capability: "contribution", reach: "assigned_work" },
      ],
    };

    const makeAcceptedRecord = (forReviewer: boolean): WireDsrDetail =>
      makeDetail(
        makeSummary({
          id: "214",
          requesterRef: "DSR-2026-014",
          identityVerificationStatus: "verified",
          requestTypes: ["erasure"],
          art19Applicable: true,
          art19NoticeStatus: "pending",
        }),
        {
          acceptedAt: "2026-02-02T09:00:00Z",
          acceptedBy: forReviewer ? { id: priya.id, displayName: priya.displayName } : priya,
          affectedSystems: [
            {
              scopeEntryId: "51",
              name: "Customer billing service",
              kind: "system",
              executionStatus: "pending",
              completedOn: null,
              note: null,
              remediationTask: {
                id: "911",
                status: "open",
                owner: forReviewer ? adaReviewerView : ada,
                unowned: true,
                severity: null,
                dueOn: "2026-02-28",
                overdue: false,
                closureNote: null,
              },
            },
            {
              scopeEntryId: "52",
              name: "Support CRM",
              kind: "system",
              executionStatus: "pending",
              completedOn: null,
              note: null,
              remediationTask: {
                id: "912",
                status: "open",
                owner: forReviewer ? omarReviewerView : omar,
                unowned: false,
                severity: null,
                dueOn: "2026-02-28",
                overdue: false,
                closureNote: null,
              },
            },
            {
              scopeEntryId: "53",
              name: "Analytics warehouse",
              kind: "system",
              executionStatus: "completed",
              completedOn: "2026-02-08",
              note: "Deleted archived events.",
              remediationTask: {
                id: "913",
                status: "verified",
                owner: forReviewer ? adaReviewerView : ada,
                unowned: true,
                severity: null,
                dueOn: "2026-02-28",
                overdue: false,
                closureNote: "Deleted archived events.",
              },
            },
            {
              scopeEntryId: "54",
              name: "Audit archive",
              kind: "system",
              executionStatus: "pending",
              completedOn: null,
              note: null,
              remediationTask: {
                id: "914",
                status: "fixed",
                owner: forReviewer ? adaReviewerView : ada,
                unowned: true,
                severity: null,
                dueOn: "2026-02-28",
                overdue: false,
                closureNote: null,
              },
            },
          ],
        },
      );

    // 1. Administrator-only former assignee cannot open tasks even when listed as task owner.
    let adminRemediationCalls = 0;
    await routeBaseSession(page, nonPrivacyAdmin);
    await page.route("**/api/data-subject-requests/214", (route) =>
      route.fulfill({ json: detailEnvelope(nonPrivacyAdmin, makeAcceptedRecord(false), false, false) }),
    );
    await page.route("**/api/remediations/**", (route) => {
      adminRemediationCalls += 1;
      return route.fulfill({ status: 403, json: { error: "role_not_allowed" } });
    });

    await page.goto("/data-subject-requests?request=214");
    const systemsList = page.getByRole("list", { name: "Affected systems" });
    await expect(systemsList).toBeVisible();
    await expect(systemsList.getByRole("button", { name: /(Open task|Review fix)$/ })).toHaveCount(0);
    expect(adminRemediationCalls).toBe(0);

    const billingRow = systemsList.getByRole("listitem").filter({ hasText: "Customer billing service" });
    const analyticsRow = systemsList.getByRole("listitem").filter({ hasText: "Analytics warehouse" });
    const archiveRow = systemsList.getByRole("listitem").filter({ hasText: "Audit archive" });
    await expect(billingRow).toContainText("No owner");
    await expect(billingRow).not.toContainText("Ada Lin");
    await expect(billingRow).not.toContainText("No longer an operator");
    await expect(analyticsRow).toContainText("Ada Lin");
    await expect(analyticsRow).not.toContainText("No longer an operator");

    // 2. Assigned Contributor sees Open task only for their own task and opens it cleanly.
    await page.unrouteAll();
    await routeBaseSession(page, contributorWithDsrRead);
    await page.route("**/api/data-subject-requests/214", (route) =>
      route.fulfill({ json: detailEnvelope(contributorWithDsrRead, makeAcceptedRecord(false), false, false) }),
    );
    await page.route("**/api/remediations/912", (route) =>
      route.fulfill({
        json: {
          id: "912",
          sourceKind: "data_subject_request",
          sourceId: "214:52",
          checkId: null,
          title: "DSR-2026-014 · Support CRM",
          targetName: "Support CRM",
          provider: null,
          failedAt: "2026-02-02T09:00:00Z",
          owner: omar,
          unowned: false,
          severity: null,
          defaultDueOn: null,
          dueOn: "2026-02-28",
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
          dataSubjectRequest: {
            dsrId: "214",
            requesterRef: "DSR-2026-014",
            requestTypes: ["erasure"],
            scopeEntryId: "52",
            systemName: "Support CRM",
            systemKind: "system",
          },
          checkDetail: null,
          verifiedAt: null,
          verifiedBy: null,
          history: [],
        },
      }),
    );

    await page.goto("/data-subject-requests?request=214");
    const crmRow = systemsList.getByRole("listitem").filter({ hasText: "Support CRM" });
    await expect(systemsList.getByRole("button", { name: /(Open task|Review fix)$/ })).toHaveCount(1);
    await expect(crmRow.getByRole("button", { name: /Open task$/ })).toBeVisible();
    await crmRow.getByRole("button", { name: /Open task$/ }).click();
    const contributorDrawer = page.getByRole("dialog", { name: "DSR-2026-014 · Support CRM" });
    await expect(contributorDrawer).toBeVisible();
    await contributorDrawer.getByRole("button", { name: "Cancel", exact: true }).click();
    await expect(contributorDrawer).toBeHidden();

    // 3. External Reviewer sees No owner on open unowned task and zero internal operator-status annotations.
    await page.unrouteAll();
    await routeBaseSession(page, reviewer);
    await page.route("**/api/data-subject-requests/214", (route) =>
      route.fulfill({ json: detailEnvelope(reviewer, makeAcceptedRecord(true), false, false) }),
    );

    await page.goto("/data-subject-requests?request=214");
    await expect(systemsList.getByRole("button", { name: /(Open task|Review fix)$/ })).toHaveCount(0);
    await expect(billingRow).toContainText("No owner");
    await expect(billingRow).not.toContainText("Ada Lin");
    await expect(billingRow).not.toContainText(/No longer an operator|Left the workspace/);
    await expect(archiveRow).toContainText("Ada Lin");
    await expect(archiveRow).not.toContainText(/No longer an operator|Left the workspace/);
    await expect(analyticsRow).toContainText("Ada Lin");
    await expect(analyticsRow).not.toContainText(/No longer an operator|Left the workspace/);

    // 4. Privacy manager reassigning an open unowned task gets validation feedback rather than a silent disabled submit.
    await page.unrouteAll();
    await routeBaseSession(page, privacyOperator);
    let current = makeAcceptedRecord(false);
    const reassignPosts: Array<Record<string, unknown>> = [];
    await page.route("**/api/data-subject-requests/214", (route) =>
      route.fulfill({ json: detailEnvelope(privacyOperator, current, true, true) }),
    );
    await page.route("**/api/data-subject-requests/214/systems/51/owner", (route) => {
      const body = route.request().postDataJSON() as Record<string, unknown>;
      reassignPosts.push(body);
      current = {
        ...current,
        affectedSystems: current.affectedSystems.map((sys) =>
          sys.scopeEntryId === "51" && sys.remediationTask
            ? { ...sys, remediationTask: { ...sys.remediationTask, owner: priya, unowned: false } }
            : sys,
        ),
      };
      return route.fulfill({ json: detailEnvelope(privacyOperator, current, true, true) });
    });

    await page.goto("/data-subject-requests?request=214");
    await expect(billingRow).toContainText("No owner");
    await expect(billingRow).not.toContainText("Ada Lin");
    await expect(analyticsRow).toContainText("Ada Lin");
    await expect(analyticsRow).not.toContainText("No longer an operator");

    await page.getByRole("button", { name: "More actions for Customer billing service task" }).click();
    await page.getByRole("menuitem", { name: "Change assignee" }).click();
    const reassignDialog = page.getByRole("dialog", { name: "Change system task assignee" });
    const saveAssignee = reassignDialog.getByRole("button", { name: "Save assignee", exact: true });
    await expect(saveAssignee).toBeEnabled();
    await saveAssignee.click();
    expect(reassignPosts).toHaveLength(0);
    await expect(reassignDialog).toContainText(/Choose an assignee/i);

    await reassignDialog.getByRole("combobox", { name: /^Assignee/ }).fill("Priya");
    await page.getByRole("option", { name: /Priya Shah/ }).click();
    await saveAssignee.click();
    await expect(notifications(page).getByText(/Assignee updated for Customer billing service/i)).toBeVisible();
    expect(reassignPosts).toEqual([
      { workspaceId: privacyOperator.workspaceId, memberId: privacyOperator.memberId, ownerMemberId: priya.id },
    ]);
    await expect(billingRow).toContainText("Priya Shah");
    await expect(billingRow).not.toContainText("No owner");
  },
);

test(
  "erasure drawer filters removed documents and versions, enforces workspace and capability boundaries, retries searches from page 1, and executes without raw IDs",
  async ({ page }) => {
    let activeSession: WorkspaceAccess = privacyAdminOperator;
    let sessionCalls = 0;

    await routeBaseSession(page, privacyAdminOperator);
    await page.route("**/api/session", (route) => {
      sessionCalls += 1;
      return route.fulfill({ json: activeSession });
    });
    await page.route("**/api/workspace/members*", (route) =>
      route.fulfill({
        json: memberPage(activeSession, [
          [priya.id, priya.displayName],
          [omar.id, omar.displayName],
        ]),
      }),
    );
    await page.route(/\/api\/program\/scope(?:\?|$)/, (route) =>
      route.fulfill({
        json: {
          access: activeSession,
          entries: [
            {
              id: "51",
              kind: "system",
              name: "Customer billing service",
              description: "Stores invoices and subscription profile data.",
              createdAt: "2026-01-01T00:00:00Z",
              createdByMemberId: priya.id,
            },
          ],
          nextBefore: null,
        },
      }),
    );

    const DIGEST_DOC = "sha256:1111111111111111111111111111111111111111111111111111111111111111";
    const DIGEST_CHECK = "sha256:2222222222222222222222222222222222222222222222222222222222222222";
    const DIGEST_EVENT = "sha256:3333333333333333333333333333333333333333333333333333333333333333";

    let current: WireDsrDetail = makeDetail(
      makeSummary({
        id: "215",
        requesterRef: "DSR-2026-015",
        identityVerificationStatus: "verified",
        requestTypes: ["erasure"],
        art19Applicable: true,
        art19NoticeStatus: "pending",
      }),
      {
        erasureTombstones: [],
        erasureRetainedItems: [],
      },
    );

    const erasedSingleDoc = {
      id: "11",
      title: "Removed tax export",
      classification: "restricted" as const,
      ownerMemberId: priya.id,
      owner: priya,
      createdByMemberId: priya.id,
      createdBy: priya,
      createdAt: "2026-10-15T10:00:00Z",
      versionCount: 1,
      currentVersion: {
        version: 1,
        fileName: "tax-2025.csv",
        contentType: "text/csv",
        sizeBytes: 2048,
        digest: DIGEST_DOC,
        uploadedAt: "2026-10-15T10:00:00Z",
        uploadedByMemberId: priya.id,
        uploadedBy: priya,
        retentionDueAt: null,
        tombstonedAt: "2026-12-02T00:00:00Z",
      },
    };
    const payrollDoc = {
      id: "12",
      title: "Payroll export Q4",
      classification: "confidential" as const,
      ownerMemberId: priya.id,
      owner: priya,
      createdByMemberId: priya.id,
      createdBy: priya,
      createdAt: "2026-11-01T10:00:00Z",
      versionCount: 2,
      currentVersion: {
        version: 2,
        fileName: "payroll-q4-v2.csv",
        contentType: "text/csv",
        sizeBytes: 4096,
        digest: DIGEST_DOC,
        uploadedAt: "2026-12-01T10:00:00Z",
        uploadedByMemberId: priya.id,
        uploadedBy: priya,
        retentionDueAt: null,
        tombstonedAt: "2026-12-03T00:00:00Z",
      },
    };
    const handbookDoc = {
      id: "13",
      title: "Employee handbook",
      classification: "internal" as const,
      ownerMemberId: priya.id,
      owner: priya,
      createdByMemberId: priya.id,
      createdBy: priya,
      createdAt: "2026-10-01T10:00:00Z",
      versionCount: 1,
      currentVersion: {
        version: 1,
        fileName: "handbook.pdf",
        contentType: "application/pdf",
        sizeBytes: 12000,
        digest: DIGEST_DOC,
        uploadedAt: "2026-10-01T10:00:00Z",
        uploadedByMemberId: priya.id,
        uploadedBy: priya,
        retentionDueAt: null,
        tombstonedAt: null,
      },
    };
    const foreignDoc = {
      ...handbookDoc,
      id: "999",
      title: "Foreign workspace secret",
    };
    const payrollVersion1 = {
      version: 1,
      fileName: "payroll-q4-v1.csv",
      contentType: "text/csv",
      sizeBytes: 3800,
      digest: DIGEST_DOC,
      uploadedAt: "2026-11-01T10:00:00Z",
      uploadedByMemberId: priya.id,
      uploadedBy: priya,
      retentionDueAt: null,
      tombstonedAt: null,
    };

    const checks = [
      {
        id: "github-branch-protection",
        title: "GitHub branch protection",
        repository: "northwind/api",
        checkedAt: "2026-12-08T12:00:00Z",
        status: "passed",
        provider: "github",
      },
      {
        id: "okta-mfa-policy",
        title: "Okta MFA policy",
        repository: "northwind.okta.com",
        checkedAt: "2026-12-07T12:00:00Z",
        status: "failed",
        provider: "okta",
      },
    ];

    const activityEvents = [
      {
        id: "701",
        kind: "evidence_exported",
        recordedAt: "2026-12-09T09:15:00Z",
        memberId: priya.id,
        member: priya,
        actor: null,
        previousMember: null,
        reviewer: null,
        controlId: null,
        controlRevision: null,
        checkId: "github-branch-protection",
        checkTitle: "GitHub branch protection",
        externalFindingId: null,
        auditEngagementId: null,
        auditItemId: null,
      },
      {
        id: "700",
        kind: "signed_in",
        recordedAt: "2026-12-08T08:00:00Z",
        memberId: omar.id,
        member: omar,
        actor: null,
        previousMember: null,
        reviewer: null,
        controlId: null,
        controlRevision: null,
        checkId: null,
        externalFindingId: null,
        auditEngagementId: null,
        auditItemId: null,
      },
    ];

    const erasurePosts: Array<Record<string, unknown>> = [];
    const documentListRequests: Array<{ search: string | null; before: string | null }> = [];
    const documentVersionRequests: Array<string | null> = [];
    let failPayrollSearchOnce = true;
    let failOlderVersionsOnce = true;
    let returnForeignDocuments = false;
    let returnForeignActivity = false;
    let activityGetCount = 0;

    await page.route("**/api/data-subject-requests/215", (route) =>
      route.fulfill({ json: detailEnvelope(activeSession, current, true, true) }),
    );
    await page.route(/\/api\/documents(?:\?|$)/, (route) => {
      const url = new URL(route.request().url());
      const rawSearch = url.searchParams.get("search");
      const before = url.searchParams.get("before");
      documentListRequests.push({ search: rawSearch, before });
      if (returnForeignDocuments) {
        return route.fulfill({
          json: {
            access: { ...activeSession, workspaceId: "other-workspace" },
            documents: [foreignDoc],
            total: 1,
            nextBefore: null,
            limits: null,
          },
        });
      }
      if (rawSearch === "Payroll" && failPayrollSearchOnce) {
        failPayrollSearchOnce = false;
        return route.fulfill({ status: 503, json: { error: "service_unavailable" } });
      }
      const search = (rawSearch ?? "").toLowerCase();
      const matched = [erasedSingleDoc, payrollDoc, handbookDoc].filter((doc) => doc.title.toLowerCase().includes(search));
      return route.fulfill({
        json: {
          access: activeSession,
          documents: matched,
          total: matched.length,
          nextBefore: rawSearch ? null : "10",
          limits: null,
        },
      });
    });
    await page.route(/\/api\/documents\/12(?:\?|$)/, (route) => {
      const before = new URL(route.request().url()).searchParams.get("before");
      documentVersionRequests.push(before);
      if (before === "2" && failOlderVersionsOnce) {
        failOlderVersionsOnce = false;
        return route.fulfill({ status: 503, json: { error: "service_unavailable" } });
      }
      if (before === "2") {
        return route.fulfill({
          json: {
            access: activeSession,
            document: payrollDoc,
            versions: [payrollVersion1],
            nextBefore: null,
            limits: null,
          },
        });
      }
      return route.fulfill({
        json: {
          access: activeSession,
          document: payrollDoc,
          versions: [payrollDoc.currentVersion],
          nextBefore: "2",
          limits: null,
        },
      });
    });
    await page.route(/\/api\/check-summaries(?:\?|$)/, (route) => {
      const search = (new URL(route.request().url()).searchParams.get("search") ?? "").toLowerCase();
      const matched = checks.filter(
        (check) => check.title.toLowerCase().includes(search) || check.repository.toLowerCase().includes(search),
      );
      return route.fulfill({
        json: { access: activeSession, checks: matched, nextCursor: null },
      });
    });
    await page.route(/\/api\/workspace\/activity(?:\?|$)/, (route) => {
      activityGetCount += 1;
      if (returnForeignActivity) {
        return route.fulfill({
          json: {
            access: { ...activeSession, workspaceId: "other-workspace" },
            events: [{ ...activityEvents[0]!, id: "999", checkTitle: "Foreign activity event" }],
            nextBefore: null,
          },
        });
      }
      const q = (new URL(route.request().url()).searchParams.get("q") ?? "").toLowerCase();
      const matched = activityEvents.filter(
        (event) => !q || event.kind.includes(q) || (event.checkTitle?.toLowerCase().includes(q) ?? false),
      );
      return route.fulfill({
        json: { access: activeSession, events: matched, nextBefore: null },
      });
    });
    await page.route("**/api/data-subject-requests/215/erasure/execute", (route) => {
      const body = route.request().postDataJSON() as {
        requestId: string;
        targets: Array<{ evidenceClass: string; recordId: string }>;
        retainedLegalBases?: Array<{ evidenceClass: string; recordId: string; legalBasis: string }>;
      };
      erasurePosts.push(body);
      const target = body.targets[0]!;
      if (target.evidenceClass === "connector_receipts" && !body.retainedLegalBases?.length) {
        return route.fulfill({
          status: 409,
          json: {
            error: "retention_legal_basis_required",
            blockedItems: [
              {
                evidenceClass: "connector_receipts",
                recordId: target.recordId,
                blockers: [{ id: "hold-1", kind: "legal_hold", label: "Matter 2026-12", reason: "Litigation hold" }],
              },
            ],
          },
        });
      }
      if (body.retainedLegalBases?.length) {
        const retained = {
          id: "ret-1",
          evidenceClass: "connector_receipts" as const,
          recordId: target.recordId,
          originalDigest: DIGEST_CHECK,
          legalBasis: body.retainedLegalBases[0]!.legalBasis,
          holdBlockers: [{ id: "hold-1", kind: "legal_hold" as const, label: "Matter 2026-12", reason: "Litigation hold" }],
          recordedBy: priya,
          recordedAt: "2026-12-10T10:05:00Z",
        };
        current = {
          ...current,
          erasureRetainedItems: [...(current.erasureRetainedItems ?? []), retained],
        };
        return route.fulfill({
          json: { access: activeSession, dsrId: "215", tombstones: [], retainedItems: [retained] },
        });
      }
      const tombstone = {
        id: `tomb-${erasurePosts.length}`,
        evidenceClass: target.evidenceClass as "uploaded_documents" | "activity_log",
        recordId: target.recordId,
        originalDigest: target.evidenceClass === "uploaded_documents" ? DIGEST_DOC : DIGEST_EVENT,
        retentionDueAt: null,
        deletedBy: priya,
        deletedAt: "2026-12-10T10:00:00Z",
        recordedAt: "2026-12-10T10:00:00Z",
        deletionReason: "DSR #215 erasure",
        dsrRequestId: "215",
        deletionTrigger: "dsr_erasure" as const,
      };
      current = {
        ...current,
        erasureTombstones: [...(current.erasureTombstones ?? []), tombstone],
      };
      return route.fulfill({
        json: { access: activeSession, dsrId: "215", tombstones: [tombstone], retainedItems: [] },
      });
    });

    await page.goto("/data-subject-requests?request=215");
    const erasureRegion = page.getByRole("region", { name: "Evidence erasure and legal basis" });
    await expect(erasureRegion).toBeVisible();

    // 1. Uploaded documents: already-removed single-version docs are disabled; failed search retries
    // from page 1; tombstoned versions are excluded and Load older versions retries with its failed cursor.
    await erasureRegion.getByRole("button", { name: "Execute erasure", exact: true }).click();
    const drawer = page.getByRole("dialog", { name: "Execute evidence erasure" });
    await expect(drawer).toBeVisible();
    await expect(drawer.getByLabel("Record ID")).toHaveCount(0);
    await expect(drawer.getByRole("checkbox", { name: /Removed tax export/ })).toBeDisabled();

    const docSearch = drawer.getByRole("searchbox", { name: "Search uploaded documents" });
    await docSearch.fill("Payroll");
    await docSearch.press("Enter");
    const retrySearchButton = drawer.getByRole("button", { name: "Retry", exact: true });
    await expect(retrySearchButton).toBeVisible();
    await retrySearchButton.click();
    await expect(drawer.getByRole("checkbox", { name: /Employee handbook/ })).toHaveCount(0);
    await expect(drawer.getByRole("checkbox", { name: /Payroll export Q4/ })).toBeEnabled();
    expect(documentListRequests.at(-1)).toEqual({ search: "Payroll", before: null });

    await drawer.getByRole("checkbox", { name: /Payroll export Q4/ }).check();
    const loadOlderButton = drawer.getByRole("button", { name: "Load older versions", exact: true });
    await expect(loadOlderButton).toBeVisible();
    const versionSelect = drawer.getByRole("combobox", { name: "Version" });
    await expect(versionSelect).toBeDisabled();

    // Tombstoned v2 is never auto-selected or submitted when page 1 has no active version.
    await drawer.getByRole("button", { name: "Execute erasure", exact: true }).click();
    await expect(drawer).toBeVisible();
    expect(erasurePosts).toHaveLength(0);

    // Failed Load older versions keeps DocumentVersionField visible and retries with cursor "2".
    await loadOlderButton.click();
    const retryVersionsButton = drawer.getByRole("button", { name: "Retry", exact: true });
    await expect(retryVersionsButton).toBeVisible();
    await expect(versionSelect).toBeVisible();
    await retryVersionsButton.click();
    await expect(versionSelect).toBeEnabled();
    expect(documentVersionRequests).toEqual([null, "2", "2"]);

    await versionSelect.click();
    await expect(page.getByRole("option", { name: /Version 2/ })).toHaveCount(0);
    await page.getByRole("option", { name: /Version 1/ }).click();
    await expect(drawer.getByRole("region", { name: "Selected items" })).toContainText("Payroll export Q4 (Version 1)");

    await drawer.getByRole("button", { name: "Execute erasure", exact: true }).click();
    await expect(drawer).toHaveCount(0);
    await expect(erasureRegion.getByRole("list", { name: "Erasure tombstones" })).toContainText("12:v1");
    expect(erasurePosts[0]).toMatchObject({
      targets: [{ evidenceClass: "uploaded_documents", recordId: "12:v1" }],
    });

    // 2. Connector receipts: search, pick check by name, handle 409 held record with legal basis.
    await erasureRegion.getByRole("button", { name: "Execute erasure", exact: true }).click();
    await expect(drawer).toBeVisible();
    await drawer.getByRole("combobox", { name: "Evidence class" }).click();
    await page.getByRole("option", { name: "Connector receipts", exact: true }).click();
    await expect(drawer.getByLabel("Record ID")).toHaveCount(0);

    const checkSearch = drawer.getByRole("searchbox", { name: "Search connector receipts" });
    await checkSearch.fill("branch");
    await checkSearch.press("Enter");
    await expect(drawer.getByRole("checkbox", { name: /Okta MFA policy/ })).toHaveCount(0);
    await drawer.getByRole("checkbox", { name: /GitHub branch protection/ }).check();
    await drawer.getByRole("button", { name: "Execute erasure", exact: true }).click();

    await expect(drawer.getByText(/Held record — legal basis required to retain/)).toBeVisible();
    await drawer.getByLabel("Legal basis for retention").fill("GDPR Art. 17(3)(e) legal hold preservation");
    await drawer.getByRole("button", { name: "Record legal basis and execute", exact: true }).click();
    await expect(drawer).toHaveCount(0);
    expect(erasurePosts).toHaveLength(3);
    expect(erasurePosts[1]!.requestId).not.toBe(erasurePosts[2]!.requestId);
    expect(erasurePosts[2]).toMatchObject({
      targets: [{ evidenceClass: "connector_receipts", recordId: "github-branch-protection" }],
      retainedLegalBases: [
        {
          evidenceClass: "connector_receipts",
          recordId: "github-branch-protection",
          legalBasis: "GDPR Art. 17(3)(e) legal hold preservation",
        },
      ],
    });

    // 3. Activity log (admitted operator holding privacy + workspace_administration): search and execute.
    await erasureRegion.getByRole("button", { name: "Execute erasure", exact: true }).click();
    await expect(drawer).toBeVisible();
    await drawer.getByRole("combobox", { name: "Evidence class" }).click();
    await page.getByRole("option", { name: "Activity log", exact: true }).click();
    await expect(drawer.getByLabel("Record ID")).toHaveCount(0);

    const activitySearch = drawer.getByRole("searchbox", { name: "Search activity log" });
    await activitySearch.fill("export");
    await activitySearch.press("Enter");
    await expect(drawer.getByRole("checkbox", { name: /Signed in/ })).toHaveCount(0);
    await drawer.getByRole("checkbox", { name: /Evidence exported/ }).check();
    await drawer.getByRole("button", { name: "Execute erasure", exact: true }).click();
    await expect(drawer).toHaveCount(0);
    expect(erasurePosts).toHaveLength(4);
    expect(erasurePosts[3]).toMatchObject({
      targets: [{ evidenceClass: "activity_log", recordId: "701" }],
    });

    // 4. Workspace scope mismatch on Activity log (ActivityScopeError) clears picker and reloads session.
    returnForeignActivity = true;
    const sessionCallsBeforeActivityMismatch = sessionCalls;
    await erasureRegion.getByRole("button", { name: "Execute erasure", exact: true }).click();
    await expect(drawer).toBeVisible();
    await drawer.getByRole("combobox", { name: "Evidence class" }).click();
    await page.getByRole("option", { name: "Activity log", exact: true }).click();
    await expect.poll(() => sessionCalls).toBeGreaterThan(sessionCallsBeforeActivityMismatch);
    await expect(page.getByText("Foreign activity event")).toHaveCount(0);
    await expect(erasureRegion).toBeVisible();
    returnForeignActivity = false;

    // 5. Workspace scope mismatch on Uploaded documents (sameAccess) clears picker and reloads into compliance_manager-only session.
    returnForeignDocuments = true;
    activeSession = privacyOperator;
    const sessionCallsBeforeDocMismatch = sessionCalls;
    await erasureRegion.getByRole("button", { name: "Execute erasure", exact: true }).click();
    await expect.poll(() => sessionCalls).toBeGreaterThan(sessionCallsBeforeDocMismatch);
    await expect(page.getByText("Foreign workspace secret")).toHaveCount(0);
    await expect(erasureRegion).toBeVisible();
    returnForeignDocuments = false;

    // 6. Compliance manager without workspace_administration makes zero activity browse calls,
    // is not offered unreadable classes (People records, Activity log), and can still erase readable classes.
    activityGetCount = 0;
    await erasureRegion.getByRole("button", { name: "Execute erasure", exact: true }).click();
    await expect(drawer).toBeVisible();
    await drawer.getByRole("combobox", { name: "Evidence class" }).click();
    await expect(page.getByRole("option", { name: "Connector receipts", exact: true })).toBeVisible();
    await expect(page.getByRole("option", { name: "Uploaded documents", exact: true })).toBeVisible();
    await expect(page.getByRole("option", { name: "People records", exact: true })).toHaveCount(0);
    await expect(page.getByRole("option", { name: "Activity log", exact: true })).toHaveCount(0);
    await page.getByRole("option", { name: "Uploaded documents", exact: true }).click();
    expect(activityGetCount).toBe(0);
    await drawer.getByRole("button", { name: "Cancel", exact: true }).click();
    await expect(drawer).toHaveCount(0);
  },
);
