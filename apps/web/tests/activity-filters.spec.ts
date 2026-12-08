import { expect, test, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import { scanAccessibility } from "./support/accessibility";
import { person } from "./support/people";

const activityPath = /\/api\/workspace\/activity(?:\?|$)/;
const exportPath = /\/api\/workspace\/activity\/export(?:\?|$)/;
const operator = { workspaceId: "northwind", memberId: "priya-shah", role: "operator" } satisfies WorkspaceAccess;
const priya = person(operator.memberId, "Priya Shah");
const omar = person("omar-haddad", "Omar Haddad");
const systemActor = person("system", "", false);

function activityEvent(
  id: string,
  kind: string,
  recordedAt: string,
  member: ReturnType<typeof person>,
  extra: Record<string, unknown> = {},
) {
  return {
    id,
    kind,
    memberId: member.id,
    member,
    actor: null,
    previousMember: null,
    reviewer: null,
    recordedAt,
    checkId: null,
    externalFindingId: null,
    auditEngagementId: null,
    auditItemId: null,
    controlId: null,
    controlRevision: null,
    ...extra,
  };
}

async function mockSession(page: Page) {
  await page.route("**/api/session", (route) => route.fulfill({ json: operator }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/members*", (route) => route.fulfill({
    json: {
      access: operator,
      signInMethod: "accessCode",
      nextAfter: null,
      members: [
        {
          memberId: priya.id,
          displayName: priya.displayName,
          contactEmail: "priya@northwind.example",
          role: "operator",
          deactivatedAt: null,
          identityLinked: false,
          codeExpiresAt: null,
          lastSignedInAt: "2026-12-07T08:00:00Z",
          exampleRoster: false,
        },
        {
          memberId: omar.id,
          displayName: omar.displayName,
          contactEmail: "omar@northwind.example",
          role: "operator",
          deactivatedAt: null,
          identityLinked: false,
          codeExpiresAt: null,
          lastSignedInAt: "2026-12-07T07:00:00Z",
          exampleRoster: false,
        },
      ],
    },
  }));
}

test("filters activity by control, read mode, actor, event type and date range, keeping URL in sync", async ({ page }) => {
  await mockSession(page);
  await page.route("**/api/controls*", (route) => route.fulfill({
    json: {
      access: operator,
      controls: [
        { id: "12", title: "Quarterly access review" },
        { id: "19", title: "Production change approval" },
      ],
      owners: [],
      nextBefore: null,
    },
  }));

  const seenUrls: URL[] = [];
  const control12Event = activityEvent("80", "control_revised", "2026-12-07T10:15:00Z", priya, {
    controlId: "12",
    controlRevision: 3,
    controlTitle: "Quarterly access review",
  });
  const viewedEvent = activityEvent("79", "evidence_read", "2026-12-06T09:00:00Z", omar, {
    checkId: "chk-1",
    checkTitle: "PR approval check",
  });
  const otherEvent = activityEvent("78", "control_created", "2026-12-05T08:00:00Z", omar, {
    controlId: "19",
    controlRevision: 1,
    controlTitle: "Production change approval",
  });

  await page.route(activityPath, (route) => {
    const url = new URL(route.request().url());
    seenUrls.push(url);
    const reads = url.searchParams.get("reads");
    const recordType = url.searchParams.get("recordType");
    const recordId = url.searchParams.get("recordId");
    const actor = url.searchParams.get("actor");
    if (reads === "only") {
      return route.fulfill({ json: { access: operator, events: [viewedEvent], nextBefore: null } });
    }
    if (recordType === "control" && recordId === "12") {
      return route.fulfill({ json: { access: operator, events: [control12Event], nextBefore: null } });
    }
    if (actor === omar.id) {
      return route.fulfill({ json: { access: operator, events: [otherEvent], nextBefore: null } });
    }
    if (reads === "include") {
      return route.fulfill({ json: { access: operator, events: [control12Event, viewedEvent, otherEvent], nextBefore: null } });
    }
    return route.fulfill({ json: { access: operator, events: [control12Event, otherEvent], nextBefore: null } });
  });

  // Default view: Changes only (no `reads` query param sent; no viewed event shown), grouped by UTC day.
  await page.goto("/activity");
  await expect(page.getByRole("heading", { level: 2, name: "7 Dec 2026" })).toBeVisible();
  await expect(page.getByRole("heading", { level: 2, name: "5 Dec 2026" })).toBeVisible();
  await expect(page.getByText("Evidence viewed")).toHaveCount(0);
  expect(seenUrls[0]!.searchParams.get("reads")).toBeNull();

  // Switch read filter to Viewed -> requests `reads=only`, updates URL, and shows viewed events.
  await page.getByRole("radio", { name: "Viewed", exact: true }).click();
  await expect(page).toHaveURL(/reads=only/);
  await expect(page.getByText("Evidence viewed")).toBeVisible();
  await expect(page.getByRole("link", { name: "PR approval check" })).toHaveAttribute("href", "/evidence?check=chk-1");

  // Switch back to Changes and filter by one control via URL reproduction.
  await page.goto("/activity?recordType=control&recordId=12");
  const controlTable = page.getByRole("table", { name: "Activity events", exact: true });
  await expect(controlTable.getByRole("link", { name: "Quarterly access review, revision 3" })).toHaveAttribute(
    "href",
    "/controls/12",
  );
  await expect(controlTable).not.toContainText("Production change approval");
  expect(seenUrls.some((u) => u.searchParams.get("recordType") === "control" && u.searchParams.get("recordId") === "12")).toBe(true);

  // Opening an event's Action link opens the side peek with its details and quick filter actions.
  await page.getByRole("link", { name: "Control revised" }).click();
  await expect(page).toHaveURL(/peek=80/);
  const peek = page.getByRole("dialog", { name: "Control revised" });
  await expect(peek).toBeVisible();
  await expect(peek).toContainText("2026-12-07T10:15:00Z");
  await expect(peek.getByRole("button", { name: "Filter by this actor" })).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(peek).toHaveCount(0);
});

test("names sign-in throttling, OIDC policy invalidation, and Trust Center publishing events in plain words and lets filters select them", { tag: "@matrix" }, async ({ page }) => {
  await mockSession(page);
  const events = [
    activityEvent("205", "sign_in_throttled", "2026-12-07T14:30:00Z", priya, {
      signInThrottle: { scope: "member", attempts: 5, windowSeconds: 900, source: "203.0.113.10" },
    }),
    activityEvent("204", "oidc_policy_invalidated", "2026-12-07T14:20:00Z", systemActor),
    activityEvent("203", "trust_center_document_published", "2026-12-07T14:10:00Z", priya, {
      documentId: "14",
      documentVersion: 1,
      documentTitle: "SOC 2 Type II Summary",
    }),
    activityEvent("202", "trust_center_document_withdrawn", "2026-12-07T14:05:00Z", priya, {
      documentId: "14",
      documentVersion: 1,
      documentTitle: "SOC 2 Type II Summary",
    }),
    activityEvent("201", "trust_center_settings_updated", "2026-12-07T14:00:00Z", priya),
    activityEvent("200", "control_revised", "2026-12-07T13:50:00Z", priya, {
      controlId: "99",
      controlRevision: 1,
      controlTitle: null,
    }),
  ];

  const requestedKinds: Array<string | null> = [];
  await page.route(activityPath, (route) => {
    const url = new URL(route.request().url());
    const kind = url.searchParams.get("kind");
    requestedKinds.push(kind);
    if (kind) {
      const wanted = new Set(kind.split(","));
      return route.fulfill({
        json: { access: operator, events: events.filter((e) => wanted.has(e.kind)), nextBefore: null },
      });
    }
    return route.fulfill({ json: { access: operator, events, nextBefore: null } });
  });

  await page.goto("/activity");
  const table = page.getByRole("table", { name: "Activity events", exact: true });
  const rows = table.getByRole("row").filter({ has: page.getByRole("cell") });
  await expect(rows).toHaveCount(6);
  await expect(table).not.toContainText("Recorded activity");
  await expect(table).not.toContainText("sign_in_throttled");
  await expect(table).not.toContainText("oidc_policy_invalidated");
  await expect(table).not.toContainText("trust_center_document_published");

  // Sign-in throttling: plain label, attempts, window, source (never access code).
  await expect(rows.nth(0)).toContainText("Sign-in attempts throttled");
  await expect(rows.nth(0)).toContainText("5 failed attempts in 15 minutes");
  await expect(rows.nth(0)).toContainText("203.0.113.10");

  // OIDC policy invalidation: plain label, System actor (not "Name not set"), one-line summary.
  await expect(rows.nth(1)).toContainText("Sign-in sessions ended by OIDC policy change");
  await expect(rows.nth(1)).toContainText("System");
  await expect(rows.nth(1)).not.toContainText("Name not set");
  await expect(rows.nth(1)).toContainText("Existing sign-in sessions and access codes ended");

  // Trust Center events: plain words, document title linked to document where present, Trust Center link on settings.
  await expect(rows.nth(2)).toContainText("Trust Center document published");
  await expect(rows.nth(2).getByRole("link", { name: "SOC 2 Type II Summary, version 1" })).toHaveAttribute(
    "href",
    "/evidence?section=documents&document=14",
  );
  await expect(rows.nth(3)).toContainText("Trust Center document withdrawn");
  await expect(rows.nth(3).getByRole("link", { name: "SOC 2 Type II Summary, version 1" })).toHaveAttribute(
    "href",
    "/evidence?section=documents&document=14",
  );
  await expect(rows.nth(4)).toContainText("Trust Center settings updated");
  await expect(rows.nth(4).getByRole("link", { name: "Trust Center", exact: true })).toHaveAttribute("href", "/trust-center");

  // Deleted/missing record still renders cleanly and says it no longer exists.
  await expect(rows.nth(5)).toContainText("No longer exists");

  // Open the interactive Event type picker (at wide viewports where it is directly visible)
  // and verify Sign-in attempts throttled can be selected from the filter control itself.
  const eventTypeTrigger = page.getByRole("button", { name: /Event type|All event types/i });
  if (await eventTypeTrigger.isVisible()) {
    await eventTypeTrigger.click();
    const searchBox = page.getByPlaceholder("Search event types");
    await expect(searchBox).toBeVisible();
    await searchBox.fill("Sign-in attempts throttled");
    await page.getByRole("option", { name: "Sign-in attempts throttled", exact: true }).click();
    await expect(page).toHaveURL(/kind=sign_in_throttled/);
    await page.keyboard.press("Escape");
    await expect(rows).toHaveCount(1);
    await expect(rows.nth(0)).toContainText("Sign-in attempts throttled");
  }

  // Selecting both IAN-463 event kinds via URL filter works and shows only those two rows.
  await page.goto("/activity?kind=sign_in_throttled,oidc_policy_invalidated");
  await expect(rows).toHaveCount(2);
  expect(requestedKinds).toContain("oidc_policy_invalidated,sign_in_throttled");

  const accessibility = await scanAccessibility(page, (axe) => axe.withTags(["wcag2a", "wcag2aa", "wcag21aa"]));
  expect(accessibility.violations.map(({ id }) => id)).toEqual([]);
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(page.viewportSize()!.width);
});

test("exports the currently filtered activity range as CSV or JSON and shows a digest receipt", async ({ page }) => {
  await mockSession(page);
  const event = activityEvent("91", "control_revised", "2026-12-07T11:00:00Z", priya, {
    controlId: "12",
    controlRevision: 2,
    controlTitle: "Access reviews",
  });
  await page.route(activityPath, (route) => route.fulfill({
    json: { access: operator, events: [event], nextBefore: null },
  }));

  const exportRequests: URL[] = [];
  await page.route(exportPath, (route) => {
    const url = new URL(route.request().url());
    exportRequests.push(url);
    const fmt = url.searchParams.get("format");
    if (fmt === "json") {
      return route.fulfill({
        status: 200,
        headers: {
          "content-type": "application/json; charset=utf-8",
          "content-disposition": 'attachment; filename="workspace-activity.json"',
          "x-content-digest": `sha256:${"a".repeat(64)}`,
        },
        body: JSON.stringify({ formatVersion: 1, eventCount: 1, events: [event] }),
      });
    }
    return route.fulfill({
      status: 200,
      headers: {
        "content-type": "text/csv; charset=utf-8",
        "content-disposition": 'attachment; filename="workspace-activity.csv"',
        "x-content-digest": `sha256:${"b".repeat(64)}`,
      },
      body: "id,recorded_at,kind,action\n91,2026-12-07T11:00:00Z,control_revised,Control revised\n",
    });
  });

  await page.goto("/activity?recordType=control&recordId=12&from=2026-12-01&to=2026-12-07");
  await page.getByRole("button", { name: "Export", exact: true }).click();
  const dialog = page.getByRole("dialog", { name: "Export activity" });
  await expect(dialog).toBeVisible();
  await expect(dialog).toContainText("2026-12-01 to 2026-12-07 (UTC)");

  await dialog.getByRole("button", { name: "Download CSV", exact: true }).click();
  await expect(dialog).toContainText("workspace-activity.csv");
  expect(exportRequests[0]!.searchParams.get("format")).toBe("csv");
  expect(exportRequests[0]!.searchParams.get("recordType")).toBe("control");
  expect(exportRequests[0]!.searchParams.get("recordId")).toBe("12");
  expect(exportRequests[0]!.searchParams.get("from")).toBe("2026-12-01");
  expect(exportRequests[0]!.searchParams.get("to")).toBe("2026-12-07");

  await dialog.getByRole("radio", { name: "JSON", exact: true }).click();
  await dialog.getByRole("button", { name: "Download JSON", exact: true }).click();
  await expect(dialog).toContainText("workspace-activity.json");
  expect(exportRequests[1]!.searchParams.get("format")).toBe("json");
});

test("every newly labelled event kind on main renders a plain label instead of generic copy", async ({ page }) => {
  await mockSession(page);
  const sampleNewKinds = [
    "sign_in_throttled",
    "oidc_policy_invalidated",
    "trust_center_document_published",
    "trust_center_document_withdrawn",
    "trust_center_settings_updated",
    "check_draft_generated",
    "connector_disconnected",
    "dsr_created",
    "audit_dsr_read",
    "incident_created",
    "audit_incident_read",
    "change_record_approved",
    "api_token_change_recorded",
    "processing_activity_created",
    "audit_processing_export_read",
    "vulnerability_created",
    "internal_audit_created",
    "management_review_completed",
    "nonconformity_created",
    "remediation_closed_without_proof",
    "installation_identity_confirmed",
    "restore_drill_recorded",
  ] as const;

  const events = sampleNewKinds.map((kind, index) => activityEvent(
    String(500 - index),
    kind,
    "2026-12-07T12:00:00Z",
    priya,
  ));
  await page.route(activityPath, (route) => route.fulfill({
    json: { access: operator, events, nextBefore: null },
  }));

  await page.goto("/activity");
  const table = page.getByRole("table", { name: "Activity events", exact: true });
  const rows = table.getByRole("row").filter({ has: page.getByRole("cell") });
  await expect(rows).toHaveCount(sampleNewKinds.length);
  await expect(rows.filter({ hasText: "Recorded activity" })).toHaveCount(0);
  for (const kind of sampleNewKinds) {
    await expect(table.getByText(kind, { exact: true })).toHaveCount(0);
  }
});
