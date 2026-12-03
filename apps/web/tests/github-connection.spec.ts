import { expect, test } from "@playwright/test";
import { scanAccessibility } from "./support/accessibility";
import { routeChecks } from "./support/checkRoutes";

const connectionPath = "**/api/connectors/github";
const capturePath = `${connectionPath}/capture`;
const verificationPath = `${connectionPath}/verify`;

const configuredConnection = {
  workspaceId: "example",
  memberId: "operator",
  configured: true,
  repository: "example/dispatch",
};

const checkpoint = "2026-11-02T00:00:00Z";
const completeWindow = {
  from: "2026-11-01T00:00:00Z",
  until: checkpoint,
  recordedAt: "2026-11-02T08:10:00Z",
  complete: true,
  reason: null,
};

const reachable = {
  workspaceId: "example",
  memberId: "operator",
  reachability: "reachable",
};

test("records one scoped pull request and opens its exact evidence", async ({ page }) => {
  await page.route(connectionPath, (route) => route.fulfill({
    json: { workspaceId: "example", memberId: "operator", configured: true, repository: "example/dispatch" },
  }));
  await page.route(capturePath, async (route) => {
    expect(route.request().method()).toBe("POST");
    expect(route.request().postDataJSON()).toEqual({ workspaceId: "example", pullRequest: 42 });
    await route.fulfill({ json: { checkId: "github-approval-example", outcome: "passed" } });
  });
  await routeChecks(page, (route) => route.fulfill({ json: { checks: [], access: null } }));

  await page.goto("/?view=github");
  const number = page.getByLabel("Pull request number");
  const submit = page.getByRole("button", { name: "Record pull request" });
  await expect(page.getByText("example/dispatch")).toBeVisible();
  for (const invalid of ["0", "1.5", "4294967296"]) {
    await number.fill(invalid);
    await expect(submit).toBeDisabled();
  }
  await number.fill("42");
  await expect(submit).toBeEnabled();
  const accessibility = await scanAccessibility(page, (axe) => axe.withTags(["wcag2a", "wcag2aa", "wcag21aa"]));
  expect(accessibility.violations.map(({ id }) => id)).toEqual([]);
  await number.press("Enter");
  await expect(page).toHaveURL(/\?view=evidence&check=github-approval-example$/);
});

test("clears the capture form when workspace permissions change", async ({ page }) => {
  await page.route(connectionPath, (route) => route.fulfill({
    json: { workspaceId: "example", memberId: "operator", configured: true, repository: "example/dispatch" },
  }));
  await page.route(capturePath, (route) => route.fulfill({ status: 403 }));

  await page.goto("/?view=github");
  await page.getByLabel("Pull request number").fill("42");
  await page.getByRole("button", { name: "Record pull request" }).click();
  await expect(page.getByRole("heading", { name: "GitHub access unavailable" })).toBeVisible();
  await expect(page.getByText("example/dispatch")).toHaveCount(0);
  await expect(page.getByLabel("Pull request number")).toHaveCount(0);
});

test("keeps the capture form on unchanged refresh and cancels it when access is revoked", async ({ page }) => {
  await page.clock.install();
  let allowed = true;
  let releaseCapture!: () => void;
  let captureSettled!: () => void;
  const heldCapture = new Promise<void>((resolve) => { releaseCapture = resolve; });
  const completedCapture = new Promise<void>((resolve) => { captureSettled = resolve; });

  await page.route(connectionPath, (route) => allowed
    ? route.fulfill({ json: { workspaceId: "example", memberId: "operator", configured: true, repository: "example/dispatch" } })
    : route.fulfill({ status: 403 }));
  await page.route(capturePath, async (route) => {
    await heldCapture;
    try {
      await route.fulfill({ json: { checkId: "stale-capture", outcome: "passed" } });
    } finally {
      captureSettled();
    }
  });

  try {
    await page.goto("/?view=github");
    const number = page.getByLabel("Pull request number");
    await number.fill("42");
    await expect(number).toBeFocused();

    const intervalRefresh = page.waitForResponse(connectionPath);
    await page.clock.fastForward(15_000);
    expect((await intervalRefresh).status()).toBe(200);
    await expect(number).toBeFocused();
    await expect(number).toHaveValue("42");

    const focusRefresh = page.waitForResponse(connectionPath);
    await page.evaluate(() => window.dispatchEvent(new Event("focus")));
    expect((await focusRefresh).status()).toBe(200);
    await expect(number).toBeFocused();
    await expect(number).toHaveValue("42");

    const started = page.waitForRequest(capturePath);
    await number.press("Enter");
    await started;

    const canceled = page.waitForEvent("requestfailed", (request) => request.url().endsWith("/capture"));
    allowed = false;
    await page.evaluate(() => document.dispatchEvent(new Event("visibilitychange")));
    await expect(page.getByRole("heading", { name: "GitHub access unavailable" })).toBeVisible();
    await expect(page.getByText("example/dispatch")).toHaveCount(0);
    await expect(number).toHaveCount(0);
    await canceled;

    releaseCapture();
    await completedCapture;
    await expect(page).toHaveURL(/\?view=github$/);
    await expect(page.getByRole("heading", { name: "GitHub access unavailable" })).toBeVisible();
  } finally {
    releaseCapture();
  }
});

test("verifies repository reachability and displays complete, incomplete and never-run coverage", async ({ page }) => {
  let calls = 0;
  await page.route(connectionPath, (route) => route.fulfill({ json: configuredConnection }));
  await page.route(verificationPath, (route) => {
    expect(route.request().method()).toBe("POST");
    expect(route.request().postDataJSON()).toEqual({ workspaceId: "example", memberId: "operator" });
    calls += 1;
    const coverage = [
      { checkpoint, lastWindow: completeWindow },
      {
        checkpoint,
        lastWindow: {
          from: checkpoint,
          until: "2026-11-03T00:00:00Z",
          recordedAt: "2026-11-03T08:10:00Z",
          complete: false,
          reason: "source_scope_unavailable",
        },
      },
      { checkpoint: null, lastWindow: null },
    ][calls - 1];
    return route.fulfill({ json: { ...reachable, coverage } });
  });

  await page.goto("/?view=github");
  const panel = page.getByRole("region", { name: "Connection verification" });
  const verify = panel.getByRole("button", { name: "Verify connection" });
  await expect(verify).toBeEnabled();
  expect(calls).toBe(0);

  await verify.click();
  await expect(panel.getByRole("status").filter({ hasText: "GitHub repository is reachable." })).toBeVisible();
  await expect(panel.getByText("Last complete checkpoint")).toBeVisible();
  await expect(panel.getByText("Complete", { exact: true })).toBeVisible();
  await expect(panel.locator(`time[datetime="${checkpoint}"]`)).toHaveCount(2);
  await expect(panel.locator(`time[datetime="${completeWindow.recordedAt}"]`)).toBeVisible();
  const accessibility = await scanAccessibility(page, (axe) => axe.withTags(["wcag2a", "wcag2aa", "wcag21aa"]));
  expect(accessibility.violations.map(({ id }) => id)).toEqual([]);

  await verify.click();
  await expect(panel.getByText("Incomplete", { exact: true })).toBeVisible();
  await expect(panel.getByText("The GitHub App could not verify access to the configured repository with the required read permissions.")).toBeVisible();
  await expect(panel.locator(`time[datetime="${checkpoint}"]`)).toHaveCount(2);
  await expect(panel.locator('time[datetime="2026-11-03T08:10:00Z"]')).toBeVisible();

  await verify.click();
  await expect(panel.getByText("No complete checkpoint recorded.")).toBeVisible();
  await expect(panel.getByText("No collection window has been recorded.")).toBeVisible();
  await expect(panel.locator("time")).toHaveCount(0);
});

test("omits verification for an unconfigured connector", async ({ page }) => {
  await page.route(connectionPath, (route) => route.fulfill({
    json: { workspaceId: "example", memberId: "operator", configured: false },
  }));
  await page.goto("/?view=github");
  await expect(page.getByRole("heading", { name: "GitHub connection required" })).toBeVisible();
  await expect(page.getByRole("button", { name: "Verify connection" })).toHaveCount(0);
});

test("uses the connector sign-in and permission states when verification access is refused", async ({ page }) => {
  let status = 401;
  await page.route(connectionPath, (route) => route.fulfill({ json: configuredConnection }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route(verificationPath, (route) => route.fulfill({ status }));

  await page.goto("/?view=github");
  await page.getByRole("button", { name: "Verify connection" }).click();
  await expect(page.getByRole("heading", { name: "Sign in to view evidence" })).toBeVisible();
  await expect(page.getByRole("button", { name: "Verify connection" })).toHaveCount(0);

  status = 403;
  await page.reload();
  await page.getByRole("button", { name: "Verify connection" }).click();
  await expect(page.getByRole("heading", { name: "GitHub access unavailable" })).toBeVisible();
  await expect(page.getByText(configuredConnection.repository)).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Verify connection" })).toHaveCount(0);
});

test("withholds mismatched verification data and displays only safe provider errors", async ({ page }) => {
  const responses = [
    { json: { ...reachable, coverage: { checkpoint, lastWindow: completeWindow } } },
    { json: { ...reachable, memberId: "different-operator", coverage: { checkpoint, lastWindow: completeWindow } } },
    { status: 502, json: { error: "source_authentication_failed", detail: "private-provider-detail" } },
    { status: 502, json: { error: "unrecognized-private-provider-detail" } },
    { status: 429 },
  ];
  await page.route(connectionPath, (route) => route.fulfill({ json: configuredConnection }));
  await page.route(verificationPath, (route) => route.fulfill(responses.shift()));
  await page.goto("/?view=github");
  const panel = page.getByRole("region", { name: "Connection verification" });
  const verify = panel.getByRole("button", { name: "Verify connection" });
  await verify.click();
  await expect(panel.getByText("Last complete checkpoint")).toBeVisible();

  await verify.click();
  await expect(panel.getByRole("alert")).toContainText("GitHub connection could not be verified");
  await expect(panel.getByText("Last complete checkpoint")).toHaveCount(0);
  await expect(panel.getByText("different-operator")).toHaveCount(0);

  await verify.click();
  await expect(panel.getByRole("alert")).toContainText("GitHub App authentication failed.");
  await expect(panel.getByText(/private-provider-detail/)).toHaveCount(0);

  await verify.click();
  await expect(panel.getByRole("alert")).toContainText("GitHub could not verify the configured repository.");
  await expect(panel.getByText(/private-provider-detail/)).toHaveCount(0);

  await verify.click();
  await expect(panel.getByRole("alert")).toContainText("GitHub rate limited the verification.");
});

test("cancels a held verification when the configured operator changes", async ({ page }) => {
  let connection = configuredConnection;
  let releaseVerification!: () => void;
  let finishVerification!: () => void;
  const heldVerification = new Promise<void>((resolve) => { releaseVerification = resolve; });
  const finishedVerification = new Promise<void>((resolve) => { finishVerification = resolve; });

  await page.route(connectionPath, (route) => route.fulfill({ json: connection }));
  await page.route(verificationPath, async (route) => {
    const requested = route.request().postDataJSON();
    if (requested.memberId === "replacement") {
      expect(requested).toEqual({ workspaceId: "example", memberId: "replacement" });
      await route.fulfill({
        json: { ...reachable, memberId: "replacement", coverage: { checkpoint: null, lastWindow: null } },
      });
      return;
    }
    expect(requested).toEqual({ workspaceId: "example", memberId: "operator" });
    await heldVerification;
    try {
      await route.fulfill({ json: { ...reachable, coverage: { checkpoint, lastWindow: completeWindow } } });
    } finally {
      finishVerification();
    }
  });

  try {
    await page.goto("/?view=github");
    const panel = page.getByRole("region", { name: "Connection verification" });
    const verify = panel.getByRole("button", { name: "Verify connection" });
    const started = page.waitForRequest(verificationPath);
    await verify.click();
    await started;

    const canceled = page.waitForEvent("requestfailed", (request) => request.url().endsWith("/verify"));
    connection = { ...configuredConnection, memberId: "replacement", repository: "example/replacement" };
    await page.evaluate(() => window.dispatchEvent(new Event("focus")));
    await expect(page.getByText("example/replacement")).toBeVisible();
    await canceled;

    releaseVerification();
    await finishedVerification;
    await expect(panel.getByText("Last complete checkpoint")).toHaveCount(0);
    await expect(panel.getByRole("alert")).toHaveCount(0);
    await verify.click();
    await expect(panel.getByText("No collection window has been recorded.")).toBeVisible();
    await expect(panel.locator(`time[datetime="${checkpoint}"]`)).toHaveCount(0);
  } finally {
    releaseVerification();
  }
});

test("hides prior verification when the workspace session changes ahead of the connector lookup", async ({ page }) => {
  let access = { workspaceId: "example", memberId: "operator", role: "operator" };
  let releaseLookup!: () => void;
  const heldLookup = new Promise<void>((resolve) => { releaseLookup = resolve; });

  await page.route("**/api/session", (route) => route.fulfill({ json: access }));
  await page.route(connectionPath, async (route) => {
    if (access.memberId === "operator") {
      await route.fulfill({ json: configuredConnection });
      return;
    }
    await heldLookup;
    await route.fulfill({
      json: { ...configuredConnection, workspaceId: access.workspaceId, memberId: access.memberId, repository: "example/replacement" },
    }).catch(() => undefined);
  });
  await page.route(verificationPath, (route) => route.fulfill({
    json: { ...reachable, coverage: { checkpoint, lastWindow: completeWindow } },
  }));

  try {
    await page.goto("/?view=github");
    const panel = page.getByRole("region", { name: "Connection verification" });
    await panel.getByRole("button", { name: "Verify connection" }).click();
    await expect(panel.locator(`time[datetime="${checkpoint}"]`)).toHaveCount(2);

    access = { workspaceId: "replacement-workspace", memberId: "replacement", role: "operator" };
    const lookup = page.waitForRequest(connectionPath);
    const session = page.waitForResponse(async (response) =>
      new URL(response.url()).pathname === "/api/session" && response.ok()
      && (await response.json()).memberId === "replacement");
    await page.evaluate(() => window.dispatchEvent(new Event("focus")));
    await Promise.all([lookup, session]);

    await expect(panel).toHaveCount(0);
    await expect(page.locator(`time[datetime="${checkpoint}"]`)).toHaveCount(0);

    releaseLookup();
    await expect(page.getByText("example/replacement")).toBeVisible();
    await expect(panel.getByRole("button", { name: "Verify connection" })).toBeVisible();
    await expect(panel.getByText("Last complete checkpoint")).toHaveCount(0);
  } finally {
    releaseLookup();
  }
});
