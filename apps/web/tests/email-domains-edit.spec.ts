import { expect, test } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { components } from "../src/generated/schema";

type State = components["schemas"]["EmailDomains"];
type Domain = components["schemas"]["EmailDomain"];

const operator = { workspaceId: "northwind", memberId: "priya-shah", role: "operator" } satisfies WorkspaceAccess;

test("edits an email domain's DKIM selectors and parked status in place", async ({ page }) => {
  const writes: Array<{ method: string; path: string; body: unknown }> = [];
  let domain: Domain = {
    name: "northwind.example",
    sendsMail: true,
    selectors: ["google"],
    dnssec: "not_signed",
    lastCheckedAt: null,
    addedAt: "2026-12-03T10:00:00Z",
    results: [],
  };

  await page.route("**/api/session", (route) => route.fulfill({ json: operator }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route(/\/api\/email-domains(?:\/[^?]*)?(?:\?|$)/, async (route) => {
    const request = route.request();
    const state = (): State => ({
      access: operator,
      resolver: "the system resolver",
      domains: [domain],
      schedule: null,
      running: false,
      lastRun: null,
    });
    if (request.method() === "GET") return route.fulfill({ json: state() });
    const url = new URL(request.url()).pathname;
    const body = request.postDataJSON() as { sendsMail: boolean; selectors: string[] };
    writes.push({ method: request.method(), path: url, body });
    if (request.method() === "PUT" && url === "/api/email-domains/northwind.example") {
      domain = { ...domain, sendsMail: body.sendsMail, selectors: body.selectors };
    }
    return route.fulfill({ json: state() });
  });

  await page.goto("/email-domains");
  const table = page.getByRole("table", { name: "Email domains" });
  await expect(table).toContainText("northwind.example");

  // Update DKIM selectors in place.
  await page.getByRole("button", { name: "Actions for northwind.example" }).click();
  await page.getByRole("menuitem", { name: "Edit domain" }).click();
  const drawer = page.getByRole("dialog", { name: "Edit domain" });
  await expect(drawer.getByLabel("Signing key names")).toHaveValue("google");
  await drawer.getByLabel("Signing key names").fill("google, selector2");
  await drawer.getByRole("button", { name: "Save changes" }).click();
  await expect(drawer).toBeHidden();
  await expect(table).toContainText("google, selector2");

  // Switch the domain to parked in place.
  await page.getByRole("button", { name: "Actions for northwind.example" }).click();
  await page.getByRole("menuitem", { name: "Edit domain" }).click();
  await drawer.getByLabel("This domain never sends mail").check();
  await expect(drawer.getByLabel("Signing key names")).toHaveCount(0);
  await drawer.getByRole("button", { name: "Save changes" }).click();
  await expect(drawer).toBeHidden();
  await expect(table).toContainText("Does not send mail (parked)");

  // Switch back to sending with a new selector in place.
  await page.getByRole("button", { name: "Actions for northwind.example" }).click();
  await page.getByRole("menuitem", { name: "Edit domain" }).click();
  await drawer.getByLabel("This domain never sends mail").uncheck();
  await drawer.getByLabel("Signing key names").fill("selector3");
  await drawer.getByRole("button", { name: "Save changes" }).click();
  await expect(drawer).toBeHidden();
  await expect(table).toContainText("selector3");

  expect(writes).toEqual([
    { method: "PUT", path: "/api/email-domains/northwind.example", body: { sendsMail: true, selectors: ["google", "selector2"] } },
    { method: "PUT", path: "/api/email-domains/northwind.example", body: { sendsMail: false, selectors: [] } },
    { method: "PUT", path: "/api/email-domains/northwind.example", body: { sendsMail: true, selectors: ["selector3"] } },
  ]);
});
