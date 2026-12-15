import { expect, test, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { components } from "../src/generated/schema";
import { person } from "./support/people";

type SigningKey = components["schemas"]["SigningKey"];

const operator = { workspaceId: "northwind", memberId: "priya-shah", role: "operator" } satisfies WorkspaceAccess;
const priya = person("priya-shah", "Priya Shah");

const keyNewest: SigningKey = {
  id: "4",
  publicKey: "6Zw1E1y8mJ5o0b3+VtqN6pQhVYw0k1u8b0r2mJx4n7A=",
  fingerprint: "3f1c 9a0e 7b42 d815",
  activatedAt: "2026-12-01T08:30:00Z",
  retiredAt: null,
  createdBy: priya,
  createdForExportId: null,
};
const keySecond: SigningKey = {
  id: "3",
  publicKey: "q3s7HkPz1wF0b9cXr2LmV5uT8yN4eJ6aD1gK0oQ3iZE=",
  fingerprint: "b04e 1d9a 62f3 8c57",
  activatedAt: "2026-11-24T08:30:00Z",
  retiredAt: "2026-12-01T08:30:00Z",
  createdBy: priya,
  createdForExportId: null,
};
const keyThird: SigningKey = {
  id: "2",
  publicKey: "m9x2KpLw4nR7t5vYc1BhJ8qW3sF6dG0zA2eU9iO5pXE=",
  fingerprint: "61d2 0f8b 93ce 4a17",
  activatedAt: "2026-11-10T08:30:00Z",
  retiredAt: "2026-11-24T08:30:00Z",
  createdBy: priya,
  createdForExportId: null,
};
const keyOldest: SigningKey = {
  id: "1",
  publicKey: "z8c4VnMb2xK6q1wEr9TyU3iO5pA7sD0fG2hJ4kL8mNE=",
  fingerprint: "a5e0 9b36 0c72 f4d1",
  activatedAt: "2026-11-02T09:00:00Z",
  retiredAt: "2026-11-10T08:30:00Z",
  createdBy: null,
  createdForExportId: "1",
};
const keyRotated: SigningKey = {
  id: "5",
  publicKey: "r5t9YpQw2eR6u1iOp8AsD3fG7hJ0kL4zX9cV2bN6mQE=",
  fingerprint: "e1a0 4b92 7d3c 05f8",
  activatedAt: "2026-12-05T10:00:00Z",
  retiredAt: null,
  createdBy: priya,
  createdForExportId: null,
};

async function mockSetupCheck(page: Page) {
  await page.route("**/api/session", (route) => route.fulfill({ json: operator }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/installation/identity", (route) => route.fulfill({
    json: { access: operator, identity: { mode: "production", collectionPaused: false } },
  }));
  await page.route(/\/api\/recovery\/drills(?:\?|$)/, (route) => route.fulfill({
    json: { access: operator, drills: [], nextBefore: null },
  }));
  await page.route(/\/api\/workspace\/setup-check(?:\?|$)/, (route) => route.fulfill({
    json: {
      access: operator,
      checkedAt: "2026-12-03T09:30:00Z",
      ready: true,
      nextStep: "open_evidence",
      probes: [
        { id: "oidc_discovery", status: "ok", code: "issuer_discovered" },
        { id: "github_app", status: "ok", code: "repository_visible" },
        { id: "active_operator", status: "ok", code: "operator_present" },
      ],
    },
  }));
}

test("pages older signing keys with Pagination across pages and back", async ({ page }) => {
  await mockSetupCheck(page);
  const reads: Array<string | null> = [];
  await page.route(/\/api\/handoff-signing-keys(?:\?|$)/, (route) => {
    const after = new URL(route.request().url()).searchParams.get("after");
    reads.push(after);
    if (after === "3") {
      return route.fulfill({ json: { access: operator, configured: true, keys: [keyThird], nextAfter: "2" } });
    }
    if (after === "2") {
      return route.fulfill({ json: { access: operator, configured: true, keys: [keyOldest], nextAfter: null } });
    }
    return route.fulfill({ json: { access: operator, configured: true, keys: [keyNewest, keySecond], nextAfter: "3" } });
  });

  await page.goto("/setup-check");
  const signing = page.getByRole("region", { name: "Audit handoff signing" });
  const list = signing.getByRole("list", { name: "Signing keys" });
  const pager = signing.getByRole("navigation", { name: "Signing key pages" });
  const previous = pager.getByRole("button", { name: "Go to previous page" });
  const next = pager.getByRole("button", { name: "Go to next page" });

  await expect(list.getByRole("listitem")).toHaveCount(2);
  await expect(list.getByText(keyNewest.fingerprint, { exact: true })).toBeVisible();
  await expect(list.getByText(keySecond.fingerprint, { exact: true })).toBeVisible();
  await expect(list.getByText(keyThird.fingerprint, { exact: true })).toHaveCount(0);
  await expect(signing.getByRole("button", { name: "Show older keys" })).toHaveCount(0);
  await expect(previous).toBeDisabled();
  await expect(next).toBeEnabled();

  await next.click();
  await expect(list.getByRole("listitem")).toHaveCount(1);
  await expect(list.getByText(keyThird.fingerprint, { exact: true })).toBeVisible();
  await expect(list.getByText(keyNewest.fingerprint, { exact: true })).toHaveCount(0);
  await expect(previous).toBeEnabled();
  await expect(next).toBeEnabled();
  expect(reads.at(-1)).toBe("3");

  await next.click();
  await expect(list.getByRole("listitem")).toHaveCount(1);
  await expect(list.getByText(keyOldest.fingerprint, { exact: true })).toBeVisible();
  await expect(list.getByText(keyThird.fingerprint, { exact: true })).toHaveCount(0);
  await expect(previous).toBeEnabled();
  await expect(next).toBeDisabled();
  expect(reads.at(-1)).toBe("2");

  await previous.click();
  await expect(list.getByRole("listitem")).toHaveCount(1);
  await expect(list.getByText(keyThird.fingerprint, { exact: true })).toBeVisible();
  await expect(next).toBeEnabled();

  await previous.click();
  await expect(list.getByRole("listitem")).toHaveCount(2);
  await expect(list.getByText(keyNewest.fingerprint, { exact: true })).toBeVisible();
  await expect(previous).toBeDisabled();
  await expect(next).toBeEnabled();
});

test("keeps already-shown signing keys when a later page fails and retries that page", async ({ page }) => {
  await mockSetupCheck(page);
  const reads: Array<string | null> = [];
  let failPageTwo = true;
  await page.route(/\/api\/handoff-signing-keys(?:\?|$)/, (route) => {
    const after = new URL(route.request().url()).searchParams.get("after");
    reads.push(after);
    if (after === "3" && failPageTwo) {
      return route.fulfill({ status: 500, json: { error: "unavailable" } });
    }
    if (after === "3") {
      return route.fulfill({ json: { access: operator, configured: false, keys: [keyThird], nextAfter: null } });
    }
    return route.fulfill({ json: { access: operator, configured: false, keys: [keySecond], nextAfter: "3" } });
  });

  await page.goto("/setup-check");
  const signing = page.getByRole("region", { name: "Audit handoff signing" });
  const list = signing.getByRole("list", { name: "Signing keys" });
  const pager = signing.getByRole("navigation", { name: "Signing key pages" });

  await expect(list.getByRole("listitem")).toHaveCount(1);
  await expect(list.getByText(keySecond.fingerprint, { exact: true })).toBeVisible();
  await expect(signing.getByRole("button", { name: /^(Rotate|Create) key$/ })).toHaveCount(0);

  await pager.getByRole("button", { name: "Go to next page" }).click();
  const statusBanner = page.getByRole("main").getByRole("status").filter({ hasText: "Signing keys could not be loaded" });
  await expect(statusBanner).toBeVisible();
  await expect(statusBanner.getByRole("button", { name: "Retry", exact: true })).toBeVisible();
  await expect(list.getByRole("listitem")).toHaveCount(1);
  await expect(list.getByText(keySecond.fingerprint, { exact: true })).toBeVisible();
  await expect(pager.getByRole("button", { name: "Go to previous page" })).toBeEnabled();
  await expect(pager.getByRole("button", { name: "Go to next page" })).toBeDisabled();

  failPageTwo = false;
  await statusBanner.getByRole("button", { name: "Retry", exact: true }).click();
  await expect(statusBanner).toHaveCount(0);
  await expect(list.getByRole("listitem")).toHaveCount(1);
  await expect(list.getByText(keyThird.fingerprint, { exact: true })).toBeVisible();
  expect(reads).toEqual([null, "3", "3"]);

  await pager.getByRole("button", { name: "Go to previous page" }).click();
  await expect(list.getByText(keySecond.fingerprint, { exact: true })).toBeVisible();
});

test("retries an initial signing keys load failure from a titled error banner", async ({ page }) => {
  await mockSetupCheck(page);
  let attempts = 0;
  await page.route(/\/api\/handoff-signing-keys(?:\?|$)/, (route) => {
    attempts += 1;
    if (attempts === 1) return route.fulfill({ status: 500, json: { error: "unavailable" } });
    return route.fulfill({ json: { access: operator, configured: true, keys: [keyNewest], nextAfter: null } });
  });

  await page.goto("/setup-check");
  const signing = page.getByRole("region", { name: "Audit handoff signing" });
  const alertBanner = page.getByRole("main").getByRole("alert").filter({ hasText: "Signing keys could not be loaded" });
  await expect(alertBanner).toBeVisible();
  await expect(signing.getByRole("list", { name: "Signing keys" })).toHaveCount(0);

  await page.getByRole("main").getByRole("button", { name: "Retry", exact: true }).click();
  await expect(alertBanner).toHaveCount(0);
  await expect(signing.getByRole("list", { name: "Signing keys" }).getByText(keyNewest.fingerprint, { exact: true })).toBeVisible();
  await expect(signing.getByRole("navigation", { name: "Signing key pages" })).toHaveCount(0);
});

test("keeps Pagination when a later page is empty and returns to page 1 after rotating a key", async ({ page }) => {
  await mockSetupCheck(page);
  let rotated = false;
  await page.route(/\/api\/handoff-signing-keys(?:\?|$)/, (route) => {
    const after = new URL(route.request().url()).searchParams.get("after");
    if (after === "3") {
      return route.fulfill({ json: { access: operator, configured: true, keys: [], nextAfter: null } });
    }
    const firstPage = rotated ? [keyRotated, { ...keyNewest, retiredAt: "2026-12-05T10:00:00Z" }] : [keyNewest, keySecond];
    return route.fulfill({ json: { access: operator, configured: true, keys: firstPage, nextAfter: "3" } });
  });
  await page.route("**/api/handoff-signing-keys/rotate", (route) => {
    rotated = true;
    return route.fulfill({
      json: {
        access: operator,
        configured: true,
        keys: [keyRotated, { ...keyNewest, retiredAt: "2026-12-05T10:00:00Z" }],
        nextAfter: "3",
      },
    });
  });

  await page.goto("/setup-check");
  const signing = page.getByRole("region", { name: "Audit handoff signing" });
  const pager = signing.getByRole("navigation", { name: "Signing key pages" });

  await pager.getByRole("button", { name: "Go to next page" }).click();
  await expect(signing.getByRole("list", { name: "Signing keys" })).toHaveCount(0);
  await expect(signing.getByRole("button", { name: "Rotate key", exact: true })).toBeVisible();
  await expect(signing.getByRole("button", { name: "Create key", exact: true })).toHaveCount(0);
  await expect(pager.getByRole("button", { name: "Go to previous page" })).toBeEnabled();

  await signing.getByRole("button", { name: "Rotate key", exact: true }).click();
  const dialog = page.getByRole("alertdialog", { name: "Rotate the signing key?" });
  await dialog.getByRole("button", { name: "Rotate key", exact: true }).click();
  await expect(dialog).toHaveCount(0);

  const list = signing.getByRole("list", { name: "Signing keys" });
  await expect(list.getByText(keyRotated.fingerprint, { exact: true })).toBeVisible();
  await expect(pager.getByRole("button", { name: "Go to previous page" })).toBeDisabled();
  await expect(pager.getByRole("button", { name: "Go to next page" })).toBeEnabled();
});

const outOfScopeSigningKeyReplies: ReadonlyArray<{
  kind: string;
  reply: { status?: number; contentType?: string; body?: string; json?: unknown };
}> = [
  {
    kind: "mismatched workspace access",
    reply: {
      json: {
        access: { ...operator, workspaceId: "other-workspace" },
        configured: true,
        keys: [keyNewest],
        nextAfter: null,
      },
    },
  },
  {
    kind: "an unreadable non-JSON body",
    reply: { status: 200, contentType: "text/html", body: "<html><body>proxy error</body></html>" },
  },
];

for (const { kind, reply } of outOfScopeSigningKeyReplies) {
  test(`a signing keys reply with ${kind} hides the signing keys section without wiping out setup check probes or looping session checks`, async ({ page }) => {
    await page.clock.install();
    let sessionReads = 0;
    let setupCheckReads = 0;
    let signingKeyReads = 0;
    await page.route("**/api/session", (route) => {
      sessionReads += 1;
      return route.fulfill({ json: operator });
    });
    await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
    await page.route(/\/api\/workspace\/setup-check(?:\?|$)/, (route) => {
      setupCheckReads += 1;
      return route.fulfill({
        json: {
          access: operator,
          checkedAt: "2026-12-03T09:30:00Z",
          ready: true,
          nextStep: "open_evidence",
          probes: [
            { id: "oidc_discovery", status: "ok", code: "issuer_discovered" },
            { id: "github_app", status: "ok", code: "repository_visible" },
            { id: "active_operator", status: "ok", code: "operator_present" },
          ],
        },
      });
    });
    await page.route(/\/api\/handoff-signing-keys(?:\?|$)/, (route) => {
      signingKeyReads += 1;
      return route.fulfill(reply);
    });

    await page.goto("/setup-check");
    await page.getByRole("region", { name: "Setup check", exact: true }).getByRole("button", { name: "Show full check", exact: true }).click();
    const signInProbes = page.getByRole("list", { name: "Sign-in items" });
    await expect(signInProbes.getByText("Identity provider")).toBeVisible();
    await expect.poll(() => signingKeyReads).toBeGreaterThanOrEqual(1);
    const signing = page.getByRole("region", { name: "Audit handoff signing" });
    await expect(signing).toHaveCount(0);

    await page.clock.fastForward(300);
    await page.evaluate(() => new Promise<void>((resolve) => requestAnimationFrame(() => requestAnimationFrame(() => resolve()))));
    expect(sessionReads).toBe(1);
    expect(setupCheckReads).toBe(1);
    expect(signingKeyReads).toBe(1);
    await expect(signInProbes.getByText("Identity provider")).toBeVisible();
    await expect(signing).toHaveCount(0);
  });
}
